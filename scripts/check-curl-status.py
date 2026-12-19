#!/usr/bin/env python3
"""Flag shell shapes that dispatch on a curl status capture.

A failed curl transfer can still print an HTTP status (a
truncated 404, say), so the printed status is only a confirmed
answer when curl's exit status is checked first: capture into
a variable, handle the capture's own status (`|| code=000`),
and only then dispatch on the variable. This scan flags the
shapes that lose that check, over comment-stripped logical
lines with capture spans located by a small shell tokenizer:

- a `$( )` or backquote capture running `curl` (or a `status`
  helper) whose status is replaced inside the capture by a
  following `||`, `&&`, `;`, newline, or a background `&`
  (with or without a following command), or, for a
  write-out capture (`-w` in any attached or
  combined-flag spelling, `--write-out`, or
  `http_code`), by a pipeline;
- a dispatch construct (`[ ]`, `[[ ]]`, `test`, `case`,
  `expr`, `(( ))`, `$(( ))`) whose segment contains such a
  capture, whatever negation, flag, or value prefix precedes
  it; `&&`/`||` inside `[[ ]]`/`(( ))` do not split the
  segment, parenthesised arithmetic before the capture
  still counts, and a dispatch after a `case` pattern
  (`404|200) test ...`) counts in its split segment;
- an `http_code`/`response_code` line, or a curl write-out
  line, masked outside the capture by `|| true`/`:`/`echo`/
  `printf`, by `exit`/`return` with a status argument
  evaluating to 0, by a lookup naming one of those
  words (`command -v -p true`, `command -v curl true`,
  `type true`, `which true`) or naming no word
  (`command -v`, `type`, `hash`), by a `hash -p`
  assignment naming a word, by a negated lookup
  that cannot succeed (`! type -x true`, `! which exit`),
  by a pipeline, by a background `&`, or by a following
  `; true`. Lookup flags are validated where the tool
  rejects them (`type -x true`, `hash -d true` do not
  mask), and a PATH-only lookup (`which`, `type -P`)
  masks only on the external words (`true`/`echo`/
  `printf`): a builtin-only `exit`/`return`/`:` operand
  among others makes it fail. A dash-spelled, empty, or
  directory lookup operand (`type true -x`, `which -- -x`,
  `type ''`, `which ..`) cannot be found and makes the
  lookup fail the same way, except as a `hash -p`
  assignment name, and `hash` records a slash name.

Command words are decoded (quotes, locale quotes
`$"..."`, escapes, ANSI-C including octal and `\\U`
escapes, path spellings) and
resolved through assignment, redirect, and keyword
(`do`, `then`, ...) command position and through
`command`/`builtin`/`exec`/`env`/`xargs`/`time`/`coproc` prefixes with their flags
(`-p`, `--`, `-i`, `-u VAR`, ...), with a redirect
anywhere among the prefix flags, lookup flags, and
operands not counting as argv, for the capture command,
the dispatch head, and the masking command alike; an
`env -S`/`--split-string` argument is argv, so the command
inside the split string resolves the same way, with the
remaining `env` arguments appended. A brace or subshell
group masks when its last command does; compound,
function-definition, and coproc masking commands are
evaluated, and invalid prefix flags do not mask. Operator characters
inside an expansion (`$((port & 0xff))`, `${p:-a&b}`), a
nested capture, or an extglob pattern, and escaped
operator characters, are word data, not operators. An
unspaced subshell capture (`$((curl ...) | cat)`) is a
capture; arithmetic variables named `curl`/`status` are
not commands.
Heredoc bodies are not shell code: a quoted-delimiter body is literal text, and
an unquoted body contributes only its expansions.

The scan is bounded: it sees direct `curl`/`status` command
words in captures. An alias, `eval`, a variable holding the
command, a renamed status helper, dispatch on a captured
variable whose status was never checked, `timeout`/`nice`
wrappers, `|| ((1))`/`|| test` masking, a lookup naming
only non-masking words (`command -v curl`), `which` flag
validity, a curl inside process substitution, and a heredoc
nested inside a capture are outside it; review owns those. A clean
scan means no listed shape matched.

Usage:
    scripts/check-curl-status.py FILE...
    scripts/check-curl-status.py --self-test

Findings print as `file:line:text`. Exit status is 1 when a
finding is reported, 0 when clean, 2 on a usage or read error.
"""

import argparse
import bisect
import re
import shlex
import sys

_STATUS_WORD_RE = re.compile(r"(?<![\w$])http_code|(?<![\w$])response_code")
# Command words that read an HTTP status: curl itself, or a
# helper named `status` (path spellings decode to these).
_STATUS_COMMANDS = {"curl", "status"}
# Marks that make a capture interior worth re-scanning:
# a status command or a status write-out variable.
_INTERIOR_MARKS = ("curl", "http_code", "response_code", "status")
_INTERIOR_MARK_RE = re.compile(r"curl|http_code|response_code|status")
_INTERIOR_OP_RE = re.compile(r"\|\||<<|;|\n|\||&")
_SEGMENT_OP_RE = re.compile(r"&&|\|\||;;|;|\n|\||(?<![>&])&(?![>&])")
_DISPATCH_MARK_RE = re.compile(r"test|\[|case|expr|\(\(")
# A line that is one capture behind an inert prefix and
# suffix: its hit is the capture interior's. The prefix
# carries no dispatch head, status mark, or operator;
# the suffix no operator but a redirect, a closer, or a
# trailing echo/printf segment.
_CHAIN_WORD = (
    r"(?:-\S+|'[^']*'|\"[^\"]*\"|\$[A-Za-z_]\w*|\$\{[^}]*\}"
    r"|[^\s;|&<>()$`'\"]+)"
)
_CHAIN_REDIRECT = (
    r"(?:\d*>&\d+|\d*>>?[^\s;|&<>()$`'\"]+|&>>?[^\s;|&<>()$`'\"]+"
    r"|\d*<[^\s;|&<>()$`'\"]+)"
)
_CHAIN_SEGMENT = (
    r"(?:[ \t]*(?:[{(][ \t]*)*(?:![ \t]*)?"
    r"(?:(?:if|while|until|then|do|else|elif)[ \t]+)*"
    r"(?:case[ \t]+\S+[ \t]+in[ \t]+[^)]*\)[ \t]*)?"
    r"(?:time[ \t]+(?:-p[ \t]+)?)?"
    r"(?:(?:command|builtin|exec)[ \t]+|env[ \t]+(?:-\S+[ \t]+)*)?"
    r"(?:" + _CHAIN_REDIRECT + r"[ \t]+)*"
    r"(?:[A-Za-z_]\w*\+?=(?:'[^']*'|\"[^\"]*\"|[^\s;|&<>()$`'\"]*)[ \t]+)*"
    r"(?:(?:echo|printf|local|export|declare|readonly|typeset|:|true|false)"
    r"(?:[ \t]+" + _CHAIN_WORD + r")*"
    r"|(?:[A-Za-z_]\w*\+?=(?:'[^']*'|\"[^\"]*\"|[^\s;|&<>()$`'\"]*)[ \t]*)+"
    r"|[A-Za-z_][\w./-]*(?:[ \t]+" + _CHAIN_WORD + r")*)?)"
)
_CHAIN_PREFIX_RE = re.compile(
    _CHAIN_SEGMENT
    + r"(?:[ \t]*(?:&&|\|\||;|\|)[ \t]*"
    + _CHAIN_SEGMENT
    + r")*"
    + r"[ \t]*(?:\$\{[A-Za-z_]\w*(?::?[-=+?])?)?"
    + r"(?:\"[^\"]*)?"
)
_CHAIN_SUFFIX_RE = re.compile(
    r"\"?(?:[ \t]*(?:[})]|&&|\|\||;;|;|\||&|"
    + _CHAIN_REDIRECT
    + r"|"
    + _CHAIN_WORD
    + r"))*[ \t]*\"?[ \t]*"
)
_DISPATCH_WORDS = {"[[", "[", "test", "case", "expr", "let"}
_TIME_NONE = {
    "append": True, "portability": True, "verbose": True,
    "quiet": True, "help": True, "version": True,
}
# Words whose lookup (`command -v true`) exits 0 and masks.
_MASKING_WORDS = {"true", ":", "echo", "printf", "exit", "return", "break", "continue"}
# Masking words a PATH-only lookup (`which`, `type -P`) can
# find; `exit`, `return`, and `:` are builtin-only.
_EXTERNAL_MASKING_WORDS = {"true", "echo", "printf"}
# Keywords after which a command word follows.
_COMMAND_KEYWORDS = {
    "if",
    "then",
    "else",
    "elif",
    "while",
    "until",
    "do",
    "!",
}
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_ARITHMETIC_NUMBER_RE = re.compile(
    r"[0-9]+#[0-9A-Za-z@_]+|[0-9][0-9A-Za-z_]*"
)
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_FLAG_RE = re.compile(r"--|\-\S+")
_FD_REDIRECT_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}[<>]")
_DIGIT_REDIRECT_RE = re.compile(r"\d+[<>]")
_REDIRECT_RE = re.compile(
    r"(?:\{[A-Za-z_][A-Za-z0-9_]*\}|\d*)(?:&>>|&>|>>|>&|<&|<>|>\||>|<)(?![<(])"
)
_HEREDOC_DELIM_RE = re.compile(
    r"-?[ \t]*((?:'[^']*'|\"[^\"]*\"|\\.|[^\s;|&()<>])+)"
)


def logical_lines(text):
    """Yield (start_line, text) logical lines, comments stripped.

    Quote, ANSI-C-quote, backquote, and `$( )`/`${ }` state
    carries across physical lines, so a `#` inside a quoted
    header value or a multiline string is data, and a comment
    inside a capture — including a backquote capture nested in
    double quotes — is stripped like one at the top level.
    Continuation backslashes and trailing `||`/`&&`/`|` join
    lines; newlines inside a joined line stay as separators.
    A heredoc body is not shell code: a quoted-delimiter body
    is dropped, and an unquoted body yields only its
    expansions, which do run.
    """
    state = "normal"  # normal, single, double, ansi, backquote
    # Stack of [kind, return_state, phase, depth]: kind is
    # "paren" for $( ), "brace" for ${ }, "backquote" for
    # ` `. return_state is the quote state to resume when
    # the construct closes. A brace phase tracks the name
    # prefix, a subscript string context, then the body.
    stack = []
    parens = []  # plain ( depth per paren context
    out = []
    start = 1
    line_no = 0
    heredocs = []  # (delimiter, quoted) bodies still to consume
    heredoc_expansion = []
    heredoc_opener = 0
    heredoc_seen = 0  # heredocs already queued for out
    heredoc_stack = []
    scan_needed = False
    compound_depth = 0
    brace_depth = 0
    join_relevant = False
    physical = text.split("\n")
    for index, raw in enumerate(physical):
        line_no = index + 1
        if heredocs:
            delimiter, quoted = heredocs[0]
            # Leading whitespace is stripped by a YAML block
            # scalar before the shell sees the script.
            if raw.strip() == delimiter:
                heredocs.pop(0)
                if not heredocs and out:
                    # The opener command ends with its last
                    # heredoc body unless it continues past it.
                    joined = "\n".join(out)
                    tail = joined.rstrip()
                    continuation = (
                        state != "normal"
                        or bool(stack)
                        or (join_relevant and compound_depth > 0)
                        or (join_relevant and brace_depth > 0)
                        or "extglob" in heredoc_stack
                        or tail.endswith("\\")
                        or tail.endswith("||")
                        or tail.endswith("&&")
                        or (tail.endswith("|") and not tail.endswith("||"))
                    )
                    if not continuation:
                        if joined.strip():
                            yield start, joined
                        out = []
                        heredoc_seen = 0
                        scan_needed = False
                        compound_depth = 0
                        brace_depth = 0
                        join_relevant = False
            elif not quoted:
                if heredoc_expansion:
                    heredoc_expansion.append(raw)
                    joined_expansion = "\n".join(heredoc_expansion)
                    opener = heredoc_opener
                    closed = (
                        _matching_paren(joined_expansion, opener + 1)
                        if joined_expansion[opener : opener + 2] == "$("
                        else _matching_backquote(joined_expansion, opener)
                    )
                    if closed is not None:
                        yield line_no, joined_expansion[opener:closed]
                        heredoc_expansion = []
                        remainder = joined_expansion[closed:]
                        for expansion in _heredoc_expansions(remainder):
                            yield line_no, expansion
                        scan_at = 0
                        while scan_at < len(remainder):
                            if remainder[scan_at] == "\\":
                                scan_at += 2
                                continue
                            if remainder[scan_at : scan_at + 2] == "$(":
                                end = _matching_paren(remainder, scan_at + 1)
                                if end is None:
                                    heredoc_expansion = [remainder]
                                    heredoc_opener = scan_at
                                    break
                                scan_at = end
                                continue
                            if remainder[scan_at] == "`":
                                end = _matching_backquote(remainder, scan_at)
                                if end is None:
                                    heredoc_expansion = [remainder]
                                    heredoc_opener = scan_at
                                    break
                                scan_at = end
                                continue
                            scan_at += 1
                elif "$(" in raw or "`" in raw:
                    expansions = _heredoc_expansions(raw)
                    for expansion in expansions:
                        yield line_no, expansion
                    scan_at = 0
                    while scan_at < len(raw):
                        if raw[scan_at] == "\\":
                            scan_at += 2
                            continue
                        if raw[scan_at : scan_at + 2] == "$(":
                            closed = _matching_paren(raw, scan_at + 1)
                            if closed is None:
                                heredoc_expansion = [raw]
                                heredoc_opener = scan_at
                                break
                            scan_at = closed
                            continue
                        if raw[scan_at] == "`":
                            closed = _matching_backquote(raw, scan_at)
                            if closed is None:
                                heredoc_expansion = [raw]
                                heredoc_opener = scan_at
                                break
                            scan_at = closed
                            continue
                        scan_at += 1
                else:
                    for expansion in _heredoc_expansions(raw):
                        yield line_no, expansion
            continue
        if not out:
            start = line_no
        i = 0
        stripped = []
        while i < len(raw):
            c = raw[i]
            n = raw[i + 1] if i + 1 < len(raw) else ""
            if state == "ansi":
                stripped.append(c)
                if c == "\\" and n:
                    stripped.append(n)
                    i += 2
                    continue
                if c == "'":
                    state = (
                        "backquote"
                        if stack and stack[-1][0] == "backquote"
                        else "normal"
                    )
                i += 1
                continue
            if state == "single":
                stripped.append(c)
                if c == "'":
                    state = (
                        "backquote"
                        if stack and stack[-1][0] == "backquote"
                        else "normal"
                    )
                elif c == "`" and stack and stack[-1][0] == "backquote":
                    state = stack.pop()[1]
                i += 1
                continue
            if state == "double":
                if c == "\\" and n in '"\\$`':
                    stripped.append(c + n)
                    i += 2
                    continue
                if c == '"':
                    state = "normal"
                    stripped.append(c)
                    i += 1
                    continue
                if c == "`":
                    stack.append(("backquote", "double"))
                    state = "backquote"
                    stripped.append(c)
                    i += 1
                    continue
                if c == "$" and n in "({":
                    kind = "paren" if n == "(" else "brace"
                    stack.append([kind, "double", "prefix", 0])
                    parens.append(0)
                    state = "normal"
                    stripped.append(c + n)
                    i += 2
                    continue
                stripped.append(c)
                i += 1
                continue
            if state == "backquote":
                if c == "\\" and n in "$`\\":
                    stripped.append(c + n)
                    i += 2
                    continue
                if c == "`":
                    state = stack.pop()[1] if stack else "normal"
                    stripped.append(c)
                    i += 1
                    continue
                if c == "$" and n == "'":
                    state = "ansi"
                    stripped.append(c + n)
                    i += 2
                    continue
                if c == "'":
                    state = "single"
                    stripped.append(c)
                    i += 1
                    continue
                if c == '"':
                    # Quotes inside the capture protect a `#`;
                    # the closing backquote still ends it (the
                    # double state checks the stack top).
                    state = "bq_double"
                    stripped.append(c)
                    i += 1
                    continue
                if c == "$" and n in "({":
                    kind = "paren" if n == "(" else "brace"
                    stack.append([kind, "backquote", "prefix", 0])
                    parens.append(0)
                    state = "normal"
                    stripped.append(c + n)
                    i += 2
                    continue
                if c == "#" and _comment_starts(raw, i):
                    # The comment ends at the closing
                    # backquote; the line resumes after it.
                    j = i + 1
                    while j < len(raw):
                        if raw[j] == "\\" and raw[j + 1 : j + 2] in "$`\\":
                            j += 2
                            continue
                        if raw[j] == "`":
                            break
                        j += 1
                    if j >= len(raw):
                        break
                    stripped.append("`")
                    state = stack.pop()[1] if stack else "normal"
                    i = j + 1
                    continue
                stripped.append(c)
                i += 1
                continue
            if state == "bq_double":
                if c == "\\" and n in '"\\$`':
                    stripped.append(c + n)
                    i += 2
                    continue
                if c == "`":
                    state = stack.pop()[1] if stack else "normal"
                    stripped.append(c)
                    i += 1
                    continue
                if c == '"':
                    state = "backquote"
                stripped.append(c)
                i += 1
                continue
            # Normal state.
            if c == "\\" and n:
                stripped.append(c + n)
                i += 2
                continue
            if c == "$" and n == "'":
                state = "ansi"
                stripped.append(c + n)
                i += 2
                continue
            if c == "'":
                state = "single"
                stripped.append(c)
                i += 1
                continue
            if c == '"':
                state = "double"
                stripped.append(c)
                i += 1
                continue
            if c == "`":
                stack.append(("backquote", "normal"))
                state = "backquote"
                stripped.append(c)
                i += 1
                continue
            if c == "$" and n in "({":
                kind = "paren" if n == "(" else "brace"
                stack.append([kind, "normal", "prefix", 0])
                parens.append(0)
                stripped.append(c + n)
                i += 2
                continue
            if stack and stack[-1][0] == "brace":
                entry = stack[-1]
                if entry[2] == "prefix":
                    if entry[3] == 0 and c in "#!":
                        entry[3] = 1
                    elif (c.isascii() and c.isalpha()) or c == "_":
                        entry[3] = 2
                    elif entry[3] == 2 and (c.isascii() and c.isalnum()):
                        pass
                    elif entry[3] == 2 and c == "[":
                        entry[2] = "subscript"
                        entry[3] = 1
                    else:
                        entry[2] = "body"
                        if c == "}":
                            state = stack.pop()[1]
                            parens.pop()
                elif entry[2] == "subscript":
                    if c == "[":
                        entry[3] += 1
                    elif c == "]":
                        entry[3] -= 1
                        if entry[3] == 0:
                            entry[2] = "body"
                elif c == "}":
                    state = stack.pop()[1]
                    parens.pop()
                stripped.append(c)
                i += 1
                continue
            if stack and stack[-1][0] == "paren":
                entry = stack[-1]
                if parens[-1] == 0 and ((c.isascii() and c.isalpha()) or c == "_"):
                    match = re.match(r"[A-Za-z_][A-Za-z0-9_-]*", raw[i:])
                    word = match.group(0)
                    if word == "case":
                        entry[2] = "case-subject"
                    elif word == "in" and entry[2] == "case-subject":
                        entry[2] = "case-pattern"
                    elif word == "esac" and entry[2] in {
                        "case-pattern", "case-branch",
                    }:
                        entry[2] = "prefix"
                    stripped.append(word)
                    i += match.end()
                    continue
                if (
                    parens[-1] == 0
                    and entry[2] == "case-branch"
                    and raw[i : i + 2] in {";;", ";&"}
                ):
                    entry[2] = "case-pattern"
                    stripped.append(raw[i : i + 2])
                    i += 2
                    continue
                if c == "(":
                    parens[-1] += 1
                elif c == ")":
                    if parens[-1] > 0:
                        parens[-1] -= 1
                    elif entry[2] == "case-pattern":
                        entry[2] = "case-branch"
                    else:
                        state = stack.pop()[1]
                        parens.pop()
                elif c == "#" and _comment_starts(raw, i):
                    break
                stripped.append(c)
                i += 1
                continue
            if c == "#" and _comment_starts(raw, i):
                break
            stripped.append(c)
            i += 1
        line = "".join(stripped)
        if _INTERIOR_MARK_RE.search(line) or "||" in line:
            join_relevant = True
        bare = re.sub(r'"[^"]*"|\'[^\']*\'', " ", line)
        for word in re.findall(
            r"\b(if|while|until|for|case|select|fi|done|esac)\b", bare
        ):
            compound_depth += 1 if word in (
                "if", "while", "until", "for", "case", "select",
            ) else -1
        compound_depth = max(0, compound_depth)
        brace_depth += len(
            re.findall(r"(?:^|[\s;|(])\{(?=[\s;]|$)", bare)
        )
        brace_depth -= len(
            re.findall(r"(?:^|[\s;])\}(?=[\s;|&)]|$)", bare)
        )
        brace_depth = max(0, brace_depth)
        if out and out[-1].endswith("\\") and not out[-1].endswith("\\\\"):
            # A continuation backslash joins the next line
            # with no separator, even inside a word.
            out[-1] = out[-1][:-1] + line
        else:
            out.append(line)
        if "<<" in line or re.search(r"[?*+@!]\(", line):
            scan_needed = True
        if scan_needed or len(out) > 1 or "\\" in line:
            joined = "\n".join(out)
        else:
            joined = line
        if scan_needed and ("<<" in line or re.search(r"[?*+@!]\(", line)):
            detected, heredoc_stack, _ = _heredoc_scan(joined)
            if len(detected) > heredoc_seen:
                heredocs.extend(detected[heredoc_seen:])
                heredoc_seen = len(detected)
        elif not scan_needed:
            heredoc_stack = []
        tail = joined.rstrip()
        continuation = (
            state != "normal"
            or bool(stack)
            or (join_relevant and compound_depth > 0)
            or (join_relevant and brace_depth > 0)
            or bool(heredocs)
            or "extglob" in heredoc_stack
            or tail.endswith("\\")
            or tail.endswith("||")
            or tail.endswith("&&")
            or (tail.endswith("|") and not tail.endswith("||"))
        )
        if continuation and index + 1 < len(physical):
            continue
        joined = "\n".join(out)
        if joined.strip():
            yield start, joined
        out = []
        heredoc_seen = 0
        scan_needed = False
        compound_depth = 0
        brace_depth = 0
        join_relevant = False
    if out and "\n".join(out).strip():
        yield start, "\n".join(out)


def _comment_starts(raw, i):
    if i == 0:
        return True
    return raw[i - 1] in " \t;|&()<>"


def _has_extglob_opener(text):
    i = 0
    while i < len(text):
        if text[i] in "'\"":
            end = _quoted_end(text, i)
            i = len(text) if end is None else end
            continue
        if text[i] == "$" and text[i + 1 : i + 2] == "(":
            end = _matching_paren(text, i + 1)
            i = len(text) if end is None else end
            continue
        if text[i] in "?*+@!" and text[i + 1 : i + 2] == "(":
            return True
        i += 1
    return False


def _name_run_before(line, back, extra=""):
    """Start of the name-character run ending at back."""
    at = back
    while at and ((line[at - 1].isascii() and line[at - 1].isalnum()) or line[at - 1] in "_-" + extra):
        at -= 1
    return at


def _array_assign_before(line, back):
    """True when `name=` or `name+=` ends at back."""
    if not back or line[back - 1] != "=":
        return False
    name_end = back - 1
    if name_end and line[name_end - 1] == "+":
        name_end -= 1
    start = _name_run_before(line, name_end)
    return any(
        (line[at].isascii() and line[at].isalpha()) or line[at] == "_"
        for at in range(start, name_end)
    )


def _function_name_before(line, back):
    """True when a command-position name ends at back."""
    start = _name_run_before(line, back)
    for at in range(start, back):
        if (line[at].isascii() and line[at].isalpha()) or line[at] == "_":
            return at == 0 or line[at - 1] in " \t;|&({\n)"
    return False


def _command_follows(line, i):
    """True when a command word follows at or after offset i."""
    while i < len(line) and line[i] in " \t\r\n":
        i += 1
    if i >= len(line):
        return False
    return (
        line[i] not in ";&|\n<>&"
        and not (line[i].isascii() and line[i].isdigit())
        and not _FD_REDIRECT_RE.match(line, i)
    )


def _heredoc_scan(line):
    """Heredocs a logical line opens, in order.

    Each entry is (delimiter, quoted). A `<<` inside quotes,
    a capture, arithmetic, an extglob pattern, an array
    assignment, or `[[ ]]` is not a heredoc; a subshell or
    process substitution does open one. `<<<` is a
    herestring and opens no body.
    """
    found = []
    i = 0
    stack = []
    stack_starts = []
    extglob_spans = []
    suppressed = {"capture", "extglob", "array", "conditional", "caseparen"}
    suppressed_depth = 0
    at_command = "command"
    coproc_pending = False
    time_pending = False
    prefix_seen = False
    pipeline_start = True
    function_pending = False
    pending = []  # [return position, stack depth, word phase]
    case_phases = []
    while i < len(line):
        c = line[i]
        n = line[i + 1] if i + 1 < len(line) else ""
        if (
            c in " \t"
            and pending
            and pending[-1][2]
            and len(stack) == pending[-1][1]
        ):
            while (
                pending
                and pending[-1][2]
                and len(stack) == pending[-1][1]
            ):
                prefix_seen = pending[-1][3] if len(pending[-1]) > 3 else False
                pending.pop()
        word_start = i == 0 or line[i - 1] in " \t;|&({\n)!"
        if c == "\\" and n:
            if at_command and word_start and not (pending and pending[-1][1] == len(stack)):
                end = _word_end(line, i)
                if end > i:
                    i = end
                    if coproc_pending:
                        coproc_pending = False
                        prefix_seen = True
                        at_command = "command" if _command_follows(line, i) else False
                    else:
                        at_command = False
                    continue
            i += 2
            continue
        if at_command and c in "\"'$`" and word_start and not (pending and pending[-1][1] == len(stack)):
            end = _word_end(line, i)
            if end > i:
                i = end
                if coproc_pending:
                    coproc_pending = False
                    prefix_seen = True
                    at_command = "command" if _command_follows(line, i) else False
                else:
                    at_command = False
                continue
        if c == "$" and n == "'":
            end = _ansi_c_end(line, i)
            i = len(line) if end is None else end
            continue
        if c == "$" and n == '"':
            end = _quoted_end(line, i + 1)
            i = len(line) if end is None else end
            continue
        if c in "'\"":
            end = _quoted_end(line, i)
            i = len(line) if end is None else end
            continue
        if c == "`":
            end = _matching_backquote(line, i)
            i = len(line) if end is None else end
            continue
        if c == "$" and n in "{[":
            end = _matching_delim(
                line, i + 1, n, "}" if n == "{" else "]"
            )
            i = len(line) if end is None else end
            continue
        if c == "$" and n == "(":
            kind, end = _dollar_paren_kind(line, i)
            if kind == "arithmetic":
                i = len(line) if end is None else end
            else:
                stack.append("capture")
                suppressed_depth += 1
                stack_starts.append(i)
                at_command = "command"
                prefix_seen = False
                pipeline_start = True
                i += 2
            continue
        if line[i : i + 2] == "[[" and at_command:
            close = line.find("]]", i + 2)
            segment = line[i + 2 : close] if close != -1 else ""
            bare = re.sub(r"!\(<<[^)]*\)", "", segment)
            if close != -1 and "<<" not in bare:
                stack.append("conditional")
                suppressed_depth += 1
                stack_starts.append(i)
                at_command = False
                i += 2
                continue
        if line[i : i + 2] == "]]" and stack and stack[-1] == "conditional":
            stack.pop()
            suppressed_depth -= 1
            stack_starts.pop()
            i += 2
            continue
        if c == "(":
            back = i
            while back and line[back - 1] in " \t":
                back -= 1
            prev = line[back - 1] if back else ""
            if n == "(":
                end = _arithmetic_command_end(line, i)
                clauses = []
                if end is not None:
                    content = line[i + 2 : end - 2]
                    start = 0
                    j = 0
                    while j < len(content):
                        ch = content[j]
                        nxt = content[j + 1] if j + 1 < len(content) else ""
                        if ch in "'\"":
                            qend = _quoted_end(content, j)
                            j = len(content) if qend is None else qend
                        elif ch == "`":
                            qend = _matching_backquote(content, j)
                            j = len(content) if qend is None else qend
                        elif ch == "$" and nxt == "(":
                            qend = _matching_paren(content, j + 1)
                            j = len(content) if qend is None else qend
                        elif ch == "$" and nxt in "{[":
                            qend = _matching_delim(
                                content, j + 1, nxt,
                                "}" if nxt == "{" else "]",
                            )
                            j = len(content) if qend is None else qend
                        elif ch == "[":
                            qend = _subscript_end(content, j)
                            j = len(content) if qend is None else qend
                        elif ch == ";":
                            clauses.append(content[start:j])
                            start = j + 1
                            j += 1
                        else:
                            j += 1
                    clauses.append(content[start:])
                if end is not None and all(
                    not clause.strip()
                    or _arithmetic_expression_plausible(clause)
                    for clause in clauses
                ):
                    i = end
                    at_command = "command"
                    prefix_seen = False
                    continue
                stack.append("subshell")
                stack_starts.append(i)
                i += 1
                continue
            if case_phases and case_phases[-1] == "pattern" and not (
                prev in "<>?*+@!"
            ):
                kind = "caseparen"
            elif prev in "<>":
                kind = "procsub"
            elif prev == "!":
                kind = "subshell" if at_command == "command" else "extglob"
            elif prev in "?*+@":
                kind = "extglob"
            elif _array_assign_before(line, back):
                kind = "array"
            elif (
                _function_name_before(line, back)
                and n == ")"
                and not pending
            ):
                kind = "function"
            else:
                kind = "subshell"
            stack.append(kind)
            if kind in suppressed:
                suppressed_depth += 1
            stack_starts.append(i - 1 if kind == "extglob" else i)
            if kind in {"subshell", "procsub"}:
                time_pending = False
                coproc_pending = False
                prefix_seen = False
                pipeline_start = True
            at_command = "command" if kind in {"subshell", "procsub"} else False
            i += 1
            continue
        if c == ")":
            if (
                case_phases
                and case_phases[-1] == "pattern"
                and stack
                and stack[-1] in {"capture", "subshell", "procsub"}
            ):
                case_phases[-1] = "branch"
                prefix_seen = False
                pipeline_start = True
                at_command = "command"
                i += 1
                continue
            popped = stack.pop() if stack else None
            if popped in suppressed:
                suppressed_depth -= 1
            popped_start = stack_starts.pop() if stack_starts else i
            while pending and pending[-1][1] > len(stack):
                pending.pop()
            if pending and len(stack) == pending[-1][1]:
                at_command = pending[-1][0]
                pending[-1][2] = True
            if popped == "extglob":
                extglob_spans.append((popped_start, i + 1))
                if pending and len(stack) == pending[-1][1]:
                    at_command = pending[-1][0]
                    pending[-1][2] = True
            if case_phases and case_phases[-1] == "pattern" and popped in {
                None, "subshell", "procsub", "caseparen",
            }:
                case_phases[-1] = "branch"
                prefix_seen = False
                pipeline_start = True
                at_command = "command"
            elif popped == "function":
                at_command = "command"
                prefix_seen = False
                pipeline_start = True
            elif pending and pending[-1][2] and at_command == pending[-1][0]:
                pass
            else:
                at_command = False
            i += 1
            continue
        if case_phases and case_phases[-1] == "branch" and line[i : i + 3] == ";;&":
            case_phases[-1] = "pattern"
            at_command = False
            i += 3
            continue
        if case_phases and case_phases[-1] == "branch" and line[i : i + 2] in {";;", ";&"}:
            case_phases[-1] = "pattern"
            at_command = False
            i += 2
            continue
        if c in ";&|\n" and not (c == "&" and n == ">"):
            time_pending = False
            coproc_pending = False
            prefix_seen = False
            if line[i : i + 2] == "||":
                pipeline_start = True
                i += 1
            elif line[i : i + 2] == "|&":
                pipeline_start = False
                i += 1
            else:
                pipeline_start = c in ";&\n"
            at_command = False if case_phases and case_phases[-1] == "pattern" else "command"
            i += 1
            continue
        if c == "{" and (i == 0 or line[i - 1] in " \t;|&()\n"):
            if _FD_REDIRECT_RE.match(line, i):
                pass
            else:
                time_pending = False
                coproc_pending = False
                prefix_seen = False
                pipeline_start = True
                if at_command:
                    at_command = "command"
                i += 1
                continue
        if c == "}":
            at_command = False
            i += 1
            continue
        if c == "[" and i > 0 and ((line[i - 1].isascii() and line[i - 1].isalnum()) or line[i - 1] == "_"):
            end = _subscript_end(line, i)
            if end is None:
                i += 1
                continue
            if at_command and (line[end : end + 1] == "=" or line[end : end + 2] == "+="):
                i = end
                continue
        if c == "!" and n != "(":
            time_pending = False
            if n in " \t({":
                at_command = "command"
                i += 1
            elif at_command and word_start:
                i = _word_end(line, i)
                at_command = False
            else:
                i += 1
            continue
        if (
            c == "-"
            and at_command
            and word_start
            and not (pending and pending[-1][1] == len(stack))
            and ((n.isascii() and n.isalpha()) or n == "-")
        ):
            match = _FLAG_RE.match(line, i)
            word = match.group(0)
            i = match.end()
            if time_pending == "flag" and word == "-p":
                time_pending = "dashdash"
                at_command = "command"
            elif time_pending and word == "--":
                time_pending = False
                at_command = "command"
            elif coproc_pending:
                coproc_pending = False
                prefix_seen = True
                at_command = "command" if _command_follows(line, i) else False
            else:
                time_pending = False
                at_command = False
            continue
        if (c.isascii() and (c.isascii() and c.isalpha())) or c == "_":
            match = _WORD_RE.match(line, i)
            word = match.group(0)
            j = match.end()
            if at_command and line[j : j + 1] == "[":
                end = _subscript_end(line, j)
                if end is not None and (line[end : end + 1] == "=" or line[end : end + 2] == "+="):
                    eq = end + (2 if line[end : end + 2] == "+=" else 1)
                    vend = _word_end(line, eq) if eq < len(line) else eq
                    if _has_extglob_opener(line[eq:vend]) or line[eq : eq + 1] == "(":
                        i = eq
                        at_command = "assign"
                        prefix_seen = True
                        time_pending = False
                        coproc_pending = False
                        pending.append(["assign", len(stack), False, prefix_seen])
                    else:
                        i = vend
                        at_command = "assign"
                    prefix_seen = True
                    time_pending = False
                    coproc_pending = False
                    continue
            if at_command and (
                line[j : j + 1] == "=" or line[j : j + 2] == "+="
            ):
                eq = j + (2 if line[j : j + 2] == "+=" else 1)
                end = _word_end(line, eq) if eq < len(line) else eq
                if _has_extglob_opener(line[eq:end]) or line[eq : eq + 1] == "(":
                    i = eq
                    at_command = "assign"
                    prefix_seen = True
                    time_pending = False
                    coproc_pending = False
                    pending.append(["assign", len(stack), False, prefix_seen])
                else:
                    i = end
                    at_command = "assign"
                prefix_seen = True
                time_pending = False
                coproc_pending = False
                continue
            if pending and pending[-1][2] and len(stack) == pending[-1][1]:
                at_command = pending[-1][0]
            elif pending and len(stack) == pending[-1][1]:
                at_command = pending[-1][0]
            elif function_pending:
                function_pending = False
                at_command = "command"
                prefix_seen = False
            elif word == "esac" and case_phases and (
                case_phases[-1] == "branch"
                or (
                    case_phases[-1] == "pattern"
                    and not (stack and stack[-1] == "caseparen")
                    and not _command_follows(line, j)
                )
            ):
                case_phases.pop()
                at_command = False
            elif coproc_pending and word != "case":
                coproc_pending = False
                prefix_seen = True
                at_command = "command" if _command_follows(line, j) else False
            elif word == "in" and case_phases and case_phases[-1] == "subject":
                case_phases[-1] = "pattern"
                at_command = False
            elif (
                at_command == "command"
                and (not prefix_seen or word in {"if", "while", "until", "case", "for"})
                and (i == 0 or line[i - 1] in " \t;|&({\n)")
                and (word != "time" or pipeline_start)
                and word in {
                "if", "elif", "then", "else", "while", "until",
                    "do", "time", "coproc", "case", "function",
                }
            ):
                at_command = "command"
                coproc_pending = word == "coproc"
                time_pending = "flag" if word == "time" else False
                function_pending = word == "function"
                if word in {"then", "do", "else"}:
                    pipeline_start = True
                    prefix_seen = False
                if word == "case":
                    case_phases.append("subject")
            else:
                at_command = False
            i = j
            continue
        if (
            at_command
            and word_start
            and not (pending and pending[-1][1] == len(stack))
            and c not in " \t;&|\n(){}<>!"
            and not _DIGIT_REDIRECT_RE.match(line, i)
        ):
            end = _word_end(line, i)
            if end > i:
                i = end
                if coproc_pending:
                    coproc_pending = False
                    prefix_seen = True
                    at_command = "command" if _command_follows(line, i) else False
                else:
                    at_command = False
                continue
        redirect = _REDIRECT_RE.match(line, i)
        if redirect and not line[i : i + 2] == "<<":
            time_pending = False
            coproc_pending = False
            prefix_seen = True
            j = redirect.end()
            while j < len(line) and line[j] in " \t":
                j += 1
            if line[j : j + 2] in {"<(", ">("}:
                pending.append([
                    at_command if at_command == "command" else False,
                    len(stack),
                    False,
                    prefix_seen,
                ])
                i = j
                at_command = False
                continue
        if redirect:
            end = _word_end(line, j) if j < len(line) else j
            if _has_extglob_opener(line[j:end]):
                pending.append([
                    at_command if at_command == "command" else False,
                    len(stack),
                    False,
                    prefix_seen,
                ])
                i = j
                at_command = False
            else:
                i = end
                if at_command == "assign":
                    at_command = False
            continue
        if line[i : i + 3] == "<<<":
            time_pending = False
            coproc_pending = False
            prefix_seen = True
        if not suppressed_depth and line[i : i + 3] == "<<<":
            # A herestring is one redirect token and opens
            # no body; consume its word with it.
            j = i + 3
            while j < len(line) and line[j] in " \t":
                j += 1
            end = _word_end(line, j) if j < len(line) else j
            if _has_extglob_opener(line[j:end]):
                pending.append([
                    at_command if at_command == "command" else False,
                    len(stack),
                    False,
                    prefix_seen,
                ])
                i = j
                at_command = False
            else:
                i = max(end, i + 3)
                if at_command == "assign":
                    at_command = False
            continue
        if (
            not suppressed_depth
            and c == "<"
            and n == "<"
            and line[i + 2 : i + 3] != "<"
        ):
            match = _HEREDOC_DELIM_RE.match(line, i + 2)
            if match:
                raw_delimiter = match.group(1)
                quoted = any(mark in raw_delimiter for mark in "'\"\\")
                found.append((_decode_word(raw_delimiter), quoted))
                i = match.end()
                continue
        i += 1
    return found, stack, extglob_spans


def _heredocs_in(line):
    return _heredoc_scan(line)[0]


def _heredoc_expansions(body):
    """The `$( )`/`$(( ))`/backquote expansions in a body line.

    Only these run in an unquoted heredoc; the rest is text.
    """
    expansions = []
    i = 0
    while i < len(body):
        c = body[i]
        n = body[i + 1] if i + 1 < len(body) else ""
        if c == "\\" and n in "$`\\":
            i += 2
            continue
        if c == "$" and n == "(":
            end = _matching_paren(body, i + 1)
            if end is None:
                break
            expansions.append(body[i:end])
            i = end
            continue
        if c == "`":
            end = _matching_backquote(body, i)
            if end is None:
                break
            expansions.append(body[i:end])
            i = end
            continue
        i += 1
    return expansions


def _blank_quoted(text):
    """Blank quoted spans, preserving length."""
    out = list(text)
    i = 0
    state = "normal"
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if state == "normal":
            if c == "\\" and n:
                i += 2
                continue
            if c == "$" and n == "'":
                state = "ansi"
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if c == "'":
                state = "single"
                out[i] = " "
            elif c == '"':
                state = "double"
                out[i] = " "
            i += 1
            continue
        out[i] = " "
        if state == "ansi" and c == "\\" and n:
            out[i + 1] = " "
            i += 2
            continue
        if state == "double" and c == "\\" and n in '"\\$`':
            out[i + 1] = " "
            i += 2
            continue
        if (state in ("single", "ansi") and c == "'") or (
            state == "double" and c == '"'
        ):
            state = "normal"
        i += 1
    return "".join(out)


def _ansi_c_end(text, open_at):
    """Offset past the closing quote of a $'...' at open_at."""
    j = open_at + 2
    while j < len(text):
        if text[j] == "\\" and j + 1 < len(text):
            j += 2
            continue
        if text[j] == "'":
            return j + 1
        j += 1
    return None


def _quoted_end(text, open_at):
    """Offset past the quote at open_at, shell-style.

    Expansions inside double quotes carry quotes of their
    own: `"$(echo '"')"`.
    """
    quote = text[open_at]
    j = open_at + 1
    while j < len(text):
        if quote == '"' and text[j] == "\\" and text[j + 1 : j + 2] in '\"\\$`':
            j += 2
            continue
        if quote == '"' and text[j] == "$" and text[j + 1 : j + 2] == "(":
            end = _expansion_paren_end(text, j + 1)
            if end is None:
                return None
            j = end
            continue
        if quote == '"' and text[j] == "$" and text[j + 1 : j + 2] == "{":
            end = _matching_delim(text, j + 1, "{", "}")
            if end is None:
                return None
            j = end
            continue
        if quote == '"' and text[j] == "`":
            end = _matching_backquote(text, j)
            if end is None:
                return None
            j = end
            continue
        if text[j] == quote:
            return j + 1
        j += 1
    return None


_SPAN_CACHE = {}
_CACHE_MISS = object()


def _span_cache(text):
    """Memo table for span scanners over one text.

    Keyed by identity with the text held, so an id cannot be
    reused while its table lives. Bounded: the table set is
    dropped when it grows past a scan's working set.
    """
    entry = _SPAN_CACHE.get(id(text))
    if entry is None or entry[0] is not text:
        if len(_SPAN_CACHE) > 64:
            _SPAN_CACHE.clear()
        entry = (text, {})
        _SPAN_CACHE[id(text)] = entry
    return entry[1]


def _matching_delim(text, open_at, open_c, close_c):
    cache = _span_cache(text)
    key = ("delim", open_c, open_at)
    result = cache.get(key, _CACHE_MISS)
    if result is _CACHE_MISS:
        result = _matching_delim_scan(text, open_at, open_c, close_c)
        cache[key] = result
    return result


def _matching_delim_scan(text, open_at, open_c, close_c):
    """Offset past the closer matching the opener at open_at.

    In a parameter expansion, a subscript after the name is
    a string context: a brace in `${aa[a}b]}` or
    `${aa[a{b]}` is key data, not the closer or an opener.
    A raw brace elsewhere does not nest; the first unquoted
    `}` closes the expansion.
    """
    depth = 0
    i = open_at
    if open_c == "{":
        depth = 1
        i = open_at + 1
        j = i + 1 if i < len(text) and text[i] in "#!" else i
        match = _NAME_RE.match(text, j)
        if match and text[match.end() : match.end() + 1] == "[":
            end = _subscript_end(text, match.end())
            if end is None:
                return None
            i = end
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
            if end is None:
                return None
            i = end
            continue
        if c in "'\"":
            end = _quoted_end(text, i)
            if end is None:
                return None
            i = end
            continue
        if c == "`":
            end = _matching_backquote(text, i)
            if end is None:
                return None
            i = end
            continue
        if c == "$" and n in "({":
            end = (
                _matching_paren(text, i + 1)
                if n == "("
                else _matching_delim(text, i + 1, "{", "}")
            )
            if end is None:
                return None
            i = end
            continue
        if open_c == "{":
            if c == "}":
                return i + 1
        elif c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


_ARITH_END_CACHE = {}


def _arithmetic_command_end(text, open_at):
    """Offset past the `))` matching the `((` at open_at."""
    key = (id(text), open_at)
    cached = _ARITH_END_CACHE.get(key)
    if cached is not None and cached[0] is text:
        return cached[1]
    result = _arithmetic_command_end_scan(text, open_at)
    if len(_ARITH_END_CACHE) > 8192:
        _ARITH_END_CACHE.clear()
    _ARITH_END_CACHE[key] = (text, result)
    return result


def _arithmetic_command_end_scan(text, open_at):
    if "))" not in text[open_at:]:
        return None
    depth = 0
    i = open_at
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
        elif c == "$" and n == '"':
            end = _quoted_end(text, i + 1)
        elif c in "'\"":
            end = _quoted_end(text, i)
        elif c == "`":
            end = _matching_backquote(text, i)
        elif c == "$" and n == "(":
            end = _expansion_paren_end(text, i + 1)
        elif c == "$" and n == "{":
            end = _matching_delim(text, i + 1, "{", "}")
        else:
            end = None
        if end is not None:
            i = end
            continue
        if c in "'\"`" or (c == "$" and n in "'\"({"):
            return None
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _expansion_paren_end(text, open_at):
    cache = _span_cache(text)
    key = ("paren", open_at)
    result = cache.get(key, _CACHE_MISS)
    if result is _CACHE_MISS:
        result = _expansion_paren_scan(text, open_at)
        cache[key] = result
    return result


def _expansion_paren_scan(text, open_at):
    """Offset past the `)` matching the `(` at open_at.

    A `case` pattern's closing `)` inside the expansion is
    not the closer: `$(case $y in a) echo hi;; esac)`.
    """
    depth = 0
    cases = []  # [depth, phase, pattern_started]
    pattern_parens = 0
    # Openers by depth: a closer records its opener's end in
    # the span cache, so nested spans are not rescanned.
    cache = _span_cache(text)
    openers = []
    command_pos = True
    pending_name = False
    i = open_at
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            command_pos = False
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
            if end is None:
                return None
            i = end
            command_pos = False
            continue
        if c in "'\"":
            end = _quoted_end(text, i)
            if end is None:
                return None
            i = end
            command_pos = False
            continue
        if c == "`":
            end = _matching_backquote(text, i)
            if end is None:
                return None
            i = end
            command_pos = False
            continue
        if c == "$" and n == "(" and i != open_at - 1:
            depth += 1
            openers.append(i + 1)
            i += 2
            command_pos = True
            continue
        if c == "$" and n == "{":
            end = _matching_delim(text, i + 1, "{", "}")
            if end is None:
                return None
            i = end
            command_pos = False
            continue
        if (c.isascii() and c.isalpha()) or c == "_":
            j = i
            while j < len(text) and ((text[j].isascii() and text[j].isalnum()) or text[j] in "_-"):
                j += 1
            word = text[i:j]
            # A keyword is a whole word: `esac.foo`, `case=1`
            # and arithmetic variables named `case` are not.
            if text[j : j + 1] not in ("", " ", "\t", "\n", ";", "&", "|", ")"):
                word = ""
            if cases and cases[-1][0] == depth:
                if word == "in" and cases[-1][1] == "subject":
                    cases[-1][1] = "pattern"
                    cases[-1][2] = False
                elif (
                    word == "esac"
                    and command_pos
                    and (
                        cases[-1][1] == "body"
                        or (cases[-1][1] == "pattern" and not cases[-1][2])
                    )
                ):
                    cases.pop()
            if cases and cases[-1][1] == "pattern" and word != "esac":
                cases[-1][2] = True
            if word == "case" and command_pos:
                cases.append([depth, "subject", False])
            if pending_name:
                # The name after `function`/`coproc`: the
                # compound command still follows.
                pending_name = False
                command_pos = True
            else:
                command_pos = word in (
                    "if", "then", "do", "else", "elif", "while", "until",
                    "time", "coproc", "function",
                )
                pending_name = word in ("function", "coproc")
            i = j
            continue
        if (
            cases
            and cases[-1][:2] == [depth, "body"]
            and text[i : i + 2] in (";;", ";&")
        ):
            cases[-1][1] = "pattern"
            cases[-1][2] = False
            pattern_parens = 0
            i += 3 if text[i : i + 3] == ";;&" else 2
            command_pos = True
            continue
        if c == "-" and command_pos:
            j = i
            while j < len(text) and text[j] not in " \t\n;&|()":
                j += 1
            i = j
            continue
        if c in "?*+@!" and n == "(" and cases and cases[-1][1] == "pattern":
            pattern_parens += 1
            i += 2
            command_pos = False
            continue
        if c == "(" and n == "(" and command_pos and depth >= 1:
            # Arithmetic command: words inside are variables,
            # not keywords. A nested capture inside it still
            # ends at its own paren, handled by the depth scan
            # in the recursive call for the outer expansion.
            end = _arithmetic_command_end(text, i)
            if end is None:
                return None
            i = end
            command_pos = False
            continue
        if c == "(":
            if not (cases and cases[-1][:2] == [depth, "pattern"]):
                depth += 1
                openers.append(i)
            i += 1
            command_pos = True
            continue
        if c == ")":
            if cases and cases[-1][:2] == [depth, "pattern"]:
                if pattern_parens:
                    pattern_parens -= 1
                else:
                    cases[-1][1] = "body"
                i += 1
                command_pos = True
                continue
            depth -= 1
            if openers:
                cache[("paren", openers.pop())] = i + 1
            if depth == 0:
                return i + 1
            i += 1
            command_pos = True
            continue
        if cases and cases[-1][1] == "pattern" and c not in " \t\n":
            cases[-1][2] = True
        if c in ";&|\n{}!":
            command_pos = True
        elif c not in " \t":
            command_pos = False
        i += 1
    for opener in openers:
        cache[("paren", opener)] = None
    return None


def _blank_operator_data(text):
    """Blank operator characters that are data, not operators.

    Quoted spans blank whole. Inside an expansion
    (`$(( ))`, `$[ ]`, `${ }`, a nested `$( )`/backquote
    capture), a process substitution, or an extglob
    pattern, and behind an escape, `&`, `|`, `;`, and
    newline are part of the word: a bitwise `&` in
    `https://x/$((port & 0xff))` backgrounds nothing.
    Length and offsets are preserved.
    """
    out = list(text)
    i = 0
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            if n in "&|;\n":
                out[i + 1] = " "
            i += 2
            continue
        if c == ">" and n == "|":
            out[i + 1] = " "
            i += 2
            continue
        if c == "$" and n == "'":
            j = i + 2
            while j < len(text):
                if text[j] == "\\" and j + 1 < len(text):
                    j += 2
                    continue
                if text[j] == "'":
                    break
                j += 1
            end = min(j + 1, len(text))
            for at in range(i, end):
                out[at] = " "
            i = end
            continue
        if c in "'\"":
            end = _quoted_end(text, i)
            if end is None:
                end = len(text)
            for at in range(i, end):
                out[at] = " "
            i = end
            continue
        end = None
        if c == "$" and n == "(":
            end = _expansion_paren_end(text, i + 1)
        elif c in "<>" and n == "(" and not (
            c == "<" and (text[i - 1] if i else " ") == "<"
        ):
            # Process substitution: operators inside run in
            # the substituted process, not this command.
            end = _expansion_paren_end(text, i + 1)
        elif c == "$" and n == "{":
            end = _matching_delim(text, i + 1, "{", "}")
        elif c == "$" and n == "[":
            end = _matching_delim(text, i + 1, "[", "]")
        elif c == "`":
            end = _matching_backquote(text, i)
        elif c in "?*+@!" and n == "(":
            end = _matching_paren(text, i + 1)
        elif c == "(" and n == "(":
            end = _arithmetic_command_end(text, i)
        if end is not None:
            for at in range(i, end):
                if text[at] in "&|;\n":
                    out[at] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _subscript_end(text, open_at):
    """Offset past the `]` matching the `[` at open_at.

    A subscript is a string context: quotes, expansions,
    nested brackets, and literal key characters are part
    of the subscript, as in `aa['key']` or `aa[foo bar]`.
    """
    depth = 0
    i = open_at
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
        elif c == "$" and n == '"':
            end = _quoted_end(text, i + 1)
        elif c in "'\"":
            end = _quoted_end(text, i)
        elif c == "`":
            end = _matching_backquote(text, i)
        elif c == "$" and n == "(":
            end = _dollar_paren_kind(text, i)[1]
        elif c == "$" and n == "{":
            end = _matching_delim(text, i + 1, "{", "}")
        elif c == "$" and n == "[":
            end = _matching_delim(text, i + 1, "[", "]")
        else:
            end = None
        if end is not None:
            i = end
            continue
        if c in "'\"`" or (c == "$" and n in "'\"({["):
            return None
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _arithmetic_tokens(text, start=0, stop=None):
    """Tokens of an arithmetic expression, or None.

    Operands are numbers, names with an optional subscript,
    double-quoted strings, and expansions. A single-quoted
    string, a semicolon, a redirect, or another shell token
    outside a subscript is not arithmetic.
    """
    if stop is None:
        stop = len(text)
    tokens = []
    i = start
    while i < stop:
        c = text[i]
        n = text[i + 1] if i + 1 < stop else ""
        if c in " \t\r\n":
            i += 1
            continue
        if (c.isascii() and c.isalpha()) or c == "_":
            j = i + 1
            while j < stop and ((text[j].isascii() and text[j].isalnum()) or text[j] == "_"):
                j += 1
            name_end = j
            if j < stop and text[j] == "[":
                end = _subscript_end(text, j)
                if end is None or end > stop:
                    return None
                j = end
            tokens.append(("name", text[i:name_end]))
            i = j
            continue
        if (c.isascii() and c.isdigit()):
            match = _ARITHMETIC_NUMBER_RE.match(text, i, stop)
            tokens.append(("operand", ""))
            i = match.end()
            continue
        if c == "$":
            if n == "(":
                end = _dollar_paren_kind(text, i)[1]
            elif n == "{":
                end = _matching_delim(text, i + 1, "{", "}")
            elif n == "[":
                end = _matching_delim(text, i + 1, "[", "]")
            elif n == '"':
                end = _quoted_end(text, i + 1)
            elif (n.isascii() and n.isalpha()) or n == "_":
                end = i + 2
                while end < stop and (
                    (text[end].isascii() and text[end].isalnum()) or text[end] == "_"
                ):
                    end += 1
            elif n and n in "@*#?$!-0123456789":
                end = i + 2
            else:
                return None
            if end is None or end > stop:
                return None
            tokens.append(("operand", ""))
            i = end
            continue
        if c == '"':
            end = _quoted_end(text, i)
            if end is None or end > stop:
                return None
            tokens.append(("operand", ""))
            i = end
            continue
        if c == "`":
            end = _matching_backquote(text, i)
            if end is None or end > stop:
                return None
            tokens.append(("operand", ""))
            i = end
            continue
        for op in (
            "<<=",
            ">>=",
            "++",
            "--",
            "**",
            "<<",
            ">>",
            "<=",
            ">=",
            "==",
            "!=",
            "&&",
            "||",
            "+=",
            "-=",
            "*=",
            "/=",
            "%=",
            "&=",
            "^=",
            "|=",
        ):
            if text.startswith(op, i):
                tokens.append(("op", op))
                i += len(op)
                break
        else:
            if c in "+-*/%<>=!~&^|?:,()[]@":
                tokens.append(("op", c))
                i += 1
                continue
            return None
    return tokens


def _arithmetic_expression_plausible(text, start=0, stop=None):
    """True when the range parses as an arithmetic expression."""
    tokens = _arithmetic_tokens(text, start, stop)
    if tokens is None:
        return False
    if not tokens:
        return True
    pos = 0
    depth = 0
    precedence = {
        "||": 1,
        "&&": 2,
        "|": 3,
        "^": 4,
        "&": 5,
        "==": 6,
        "!=": 6,
        "<=": 7,
        ">=": 7,
        "<": 7,
        ">": 7,
        "<<": 8,
        ">>": 8,
        "+": 9,
        "-": 9,
        "*": 10,
        "/": 10,
        "%": 10,
        "**": 11,
    }
    assignment_ops = {
        "=",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "<<=",
        ">>=",
        "&=",
        "^=",
        "|=",
    }

    def peek():
        return tokens[pos] if pos < len(tokens) else (None, None)

    def take(kind=None, value=None):
        nonlocal pos
        token = peek()
        if kind is not None and token[0] != kind:
            return False
        if value is not None and token[1] != value:
            return False
        pos += 1
        return True

    def consume_balanced(open_value, close_value, level):
        nonlocal pos
        while pos < len(tokens):
            value = tokens[pos][1]
            pos += 1
            if value == open_value:
                level += 1
            elif value == close_value:
                level -= 1
                if level == 0:
                    return True
        return False

    def primary():
        nonlocal depth
        kind, _value = peek()
        if kind in ("operand", "name"):
            return take()
        if take("op", "("):
            if depth >= 100:
                return consume_balanced("(", ")", 1)
            depth += 1
            result = expression() and take("op", ")")
            depth -= 1
            return result
        return False

    def postfix():
        if not primary():
            return False
        if peek() in (("op", "++"), ("op", "--")):
            take()
        return True

    def unary():
        while peek()[0] == "op" and peek()[1] in (
            "++",
            "--",
            "+",
            "-",
            "!",
            "~",
        ):
            prefix = peek()[1]
            take()
            if prefix in ("++", "--"):
                return peek()[0] == "name" and primary()
        return postfix()

    def binary(min_precedence):
        if not unary():
            return False
        while True:
            kind, value = peek()
            level = precedence.get(value) if kind == "op" else None
            if level is None or level < min_precedence:
                return True
            take()
            if value == "**":
                if not unary():
                    return False
            elif not binary(level + 1):
                return False

    def assignment():
        nonlocal pos
        while True:
            following = tokens[pos + 1] if pos + 1 < len(tokens) else (None, None)
            if (
                peek()[0] == "name"
                and following[0] == "op"
                and following[1] in assignment_ops
            ):
                pos += 2
                continue
            if not binary(1):
                return False
            if not take("op", "?"):
                return True
            if not (expression() and take("op", ":")):
                return False

    def expression():
        if not assignment():
            return False
        while take("op", ","):
            if not assignment():
                return False
        return True

    try:
        return expression() and pos == len(tokens)
    except RecursionError:
        return True


def _arithmetic_expansion_end(text, open_at):
    """End of a `$(( ))` arithmetic expansion, or None.

    None means the first `(` closes as a capture subshell:
    `$((curl ...) | cat)` has no arithmetic `))` closer.
    """
    if "))" not in text[open_at:]:
        return None
    depth = 0
    i = open_at + 3
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
        elif c == "$" and n == '"':
            end = _quoted_end(text, i + 1)
        elif c in "'\"":
            end = _quoted_end(text, i)
        elif c == "`":
            end = _matching_backquote(text, i)
        elif c == "$" and n == "(":
            end = _dollar_paren_kind(text, i)[1]
        elif c == "$" and n == "{":
            end = _matching_delim(text, i + 1, "{", "}")
        elif c == "$" and n == "[":
            end = _matching_delim(text, i + 1, "[", "]")
        else:
            end = None
        if end is not None:
            i = end
            continue
        if c in "'\"`" or (c == "$" and n in "'\"({["):
            return None
        if c == "(":
            depth += 1
        elif c == ")":
            if depth:
                depth -= 1
            elif n == ")":
                return i + 2
            else:
                return None
        i += 1
    return None


def _dollar_paren_kind(text, open_at):
    cache = _span_cache(text)
    key = ("kind", open_at)
    result = cache.get(key, _CACHE_MISS)
    if result is _CACHE_MISS:
        result = _dollar_paren_kind_scan(text, open_at)
        cache[key] = result
    return result


def _dollar_paren_kind_scan(text, open_at):
    """(kind, end) for a `$(` at open_at.

    `$((` is arithmetic only with an arithmetic closer and
    an arithmetic expression. `$((curl ...) | cat)` is a
    capture running a subshell, and `$((curl ... | cat))`
    carries command words, not an arithmetic expression.
    """
    if text[open_at + 2 : open_at + 3] != "(":
        end = _matching_paren(text, open_at + 1)
        return ("capture", end) if end is not None else (None, None)
    arithmetic_end = _arithmetic_expansion_end(text, open_at)
    if arithmetic_end is not None:
        if _arithmetic_expression_plausible(
            text, open_at + 3, arithmetic_end - 2
        ):
            return ("arithmetic", arithmetic_end)
        return ("capture", arithmetic_end)
    end = _matching_paren(text, open_at + 1)
    return ("capture", end) if end is not None else (None, None)


def _backquote_inner(span_text):
    """Interior of a backquote span, escapes resolved."""
    if span_text.startswith("\\`") and span_text.endswith("\\`"):
        inner = span_text[2:-2]
    elif span_text.startswith("`") and span_text.endswith("`"):
        inner = span_text[1:-1]
    else:
        return span_text
    return re.sub(r"\\([$`\\])", r"\1", inner)


def _capture_spans(text):
    """All $( ) and backquote spans as (start, end) offsets.

    Nested captures are included. `$((` arithmetic is not a
    capture; a capture inside it still is. An unspaced
    subshell capture is a capture.
    """
    return _capture_spans_range(text, 0, len(text))


def _capture_spans_range(text, start, stop):
    # Iterative: descending into a capture pushes the resume
    # point, so nested spans append to one list in start
    # order without per-level list copying.
    spans = []
    stack = []
    cache = _span_cache(text)
    i = start
    state = "normal"
    while True:
        while i < stop:
            c = text[i]
            n = text[i + 1] if i + 1 < stop else ""
            if state == "backquote":
                # Inside backquotes, an escaped backquote
                # pair is a nested capture.
                if c == "\\" and n == "`":
                    end = _matching_escaped_backquote(text, i)
                    if end is not None and end <= stop:
                        spans.append((i, end))
                        stack.append((end, stop, state))
                        i, stop = i + 2, end - 2
                        continue
                    i += 2
                    continue
                if c == "$" and n == "(":
                    kind, end = cache.get(("kind", i)) or _dollar_paren_kind(
                        text, i
                    )
                    if kind == "capture" and end is not None and end <= stop:
                        spans.append((i, end))
                        stack.append((end, stop, state))
                        i, stop, state = i + 2, end - 1, "normal"
                        continue
                if c == "`":
                    end = _matching_backquote(text, i)
                    if end is not None and end <= stop:
                        spans.append((i, end))
                        stack.append((end, stop, state))
                        i, stop = i + 1, end - 1
                        continue
                i += 1
                continue
            if state == "normal":
                if c == "\\" and n:
                    i += 2
                    continue
                if c == "$" and n == "'":
                    state = "ansi"
                    i += 2
                    continue
                if c == "'":
                    state = "single"
                elif c == '"':
                    state = "double"
                elif c == "$" and n == "(":
                    kind, end = cache.get(("kind", i)) or _dollar_paren_kind(
                        text, i
                    )
                    if kind == "capture" and end is not None and end <= stop:
                        spans.append((i, end))
                        stack.append((end, stop, state))
                        i, stop, state = i + 2, end - 1, "normal"
                        continue
                elif c == "`":
                    end = _matching_backquote(text, i)
                    if end is not None and end <= stop:
                        spans.append((i, end))
                        stack.append((end, stop, state))
                        i, stop, state = i + 1, end - 1, "backquote"
                        continue
                i += 1
                continue
            # Inside quotes, a capture still starts: "$(curl ...)"
            # and "`curl ...`" are captures in double quotes.
            if state == "double" and c == "\\" and n in '"\\$`':
                i += 2
                continue
            if state == "double" and c == "$" and n == "(":
                kind, end = cache.get(("kind", i)) or _dollar_paren_kind(text, i)
                if kind == "capture" and end is not None and end <= stop:
                    spans.append((i, end))
                    stack.append((end, stop, state))
                    i, stop, state = i + 2, end - 1, "normal"
                    continue
            if state == "double" and c == "`":
                end = _matching_backquote(text, i)
                if end is not None and end <= stop:
                    spans.append((i, end))
                    stack.append((end, stop, state))
                    i, stop, state = i + 1, end - 1, "backquote"
                    continue
            if state == "ansi" and c == "\\" and n:
                i += 2
                continue
            if (state in ("single", "ansi") and c == "'") or (
                state == "double" and c == '"'
            ):
                state = "normal"
            i += 1
        if not stack:
            return spans
        i, stop, state = stack.pop()

def _matching_paren(text, open_at):
    """Offset past the `)` matching the `(` at open_at."""
    return _expansion_paren_end(text, open_at)


def _matching_escaped_backquote(text, open_at):
    """Offset past the closing \\` of a nested backquote."""
    i = open_at + 2
    while i < len(text):
        if text[i] == "\\" and text[i + 1 : i + 2] == "`":
            return i + 2
        if text[i] == "\\":
            i += 2
            continue
        i += 1
    return None


def _matching_backquote(text, open_at):
    i = open_at + 1
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n in "$`\\":
            i += 2
            continue
        if c == "`":
            return i + 1
        i += 1
    return None


class _Token:
    """One shell token: a word, an operator, or a redirect."""

    __slots__ = ("kind", "raw", "start", "end", "attached", "_word")

    def __init__(self, kind, raw, start, end, attached=False):
        self.kind = kind  # "word", "op", or "redirect"
        self.raw = raw
        self.start = start
        self.end = end
        # A redirect whose target is part of the token
        # (`2>/dev/null`), so no following word is consumed.
        self.attached = attached
        self._word = None

    @property
    def word(self):
        if self._word is None:
            self._word = _decode_word(self.raw)
        return self._word


def _tokens(text):
    """Tokenise shell text into words, operators, redirects.

    Quotes, escapes, ANSI-C quotes, `$( )`/`${ }` expansions,
    and backquotes stay inside the word they belong to, so a
    quoted or escaped command word decodes to the command it
    runs and an operator inside quotes is data.
    """
    tokens = []
    i = 0
    while i < len(text):
        c = text[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "\\" and text[i + 1 : i + 2] == "\n":
            i += 2
            continue
        if c == "\n":
            tokens.append(_Token("op", "\n", i, i + 1))
            i += 1
            continue
        if text[i : i + 3] == ";;&":
            tokens.append(_Token("op", ";;&", i, i + 3))
            i += 3
            continue
        two = text[i : i + 2]
        if two in ("||", "&&", ";;", "|&", ";&"):
            tokens.append(_Token("op", two, i, i + 2))
            i += 2
            continue
        if two in ("&>",) or text[i : i + 3] == "&>>":
            redirect = re.match(r"&>>?", text[i:])
            end = i + redirect.end()
            attached = end < len(text) and text[end] not in " \t\n;|&()"
            if attached:
                end = _word_end(text, end)
            tokens.append(_Token("redirect", text[i:end], i, end, attached))
            i = end
            continue
        if c in ";|&()":
            tokens.append(_Token("op", c, i, i + 1))
            i += 1
            continue
        redirect = re.match(
            r"(?:\{[A-Za-z_][A-Za-z0-9_]*\}|\d*)"
            r"(?:>>|>&|<>|>\||<<<?|<&|<|>)|&>>?",
            text[i:],
        )
        if redirect and not (
            redirect.group(0).endswith("<")
            and text[i + redirect.end() : i + redirect.end() + 1] == "("
        ):
            end = i + redirect.end()
            attached = end < len(text) and text[end] not in " \t\n;|&()"
            if attached:
                end = _word_end(text, end)
            tokens.append(_Token("redirect", text[i:end], i, end, attached))
            i = end
            continue
        end = _word_end(text, i)
        if end == i:  # a stray character: consume it as a word
            end = i + 1
        tokens.append(_Token("word", text[i:end], i, end))
        i = end
    return tokens


def _word_end(text, i):
    """The offset where the shell word starting at `i` ends."""
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c in "?*+@!" and n == "(":
            end = _matching_paren(text, i + 1)
            i = len(text) if end is None else end
            continue
        if c in "<>" and n == "(":
            end = _expansion_paren_end(text, i + 1)
            i = len(text) if end is None else end
            continue
        if c in " \t\r\n;|&()<>":
            break
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
            i = len(text) if end is None else end
            continue
        if c == "$" and n == '"':
            end = _quoted_end(text, i + 1)
            i = len(text) if end is None else end
            continue
        if c in "'\"":
            end = _quoted_end(text, i)
            i = len(text) if end is None else end
            continue
        if c == "`":
            end = _matching_backquote(text, i)
            i = len(text) if end is None else end
            continue
        if c == "$" and n == "(":
            end = _matching_paren(text, i + 1)
            i = len(text) if end is None else end
            continue
        if c == "$" and n == "{":
            end = _matching_delim(text, i + 1, "{", "}")
            i = len(text) if end is None else end
            continue
        if c == "$" and n == "[":
            end = _matching_delim(text, i + 1, "[", "]")
            i = len(text) if end is None else end
            continue
        i += 1
    return i


def _skip_redirect(tokens, i):
    """The token after the redirect at `i` and its target."""
    if tokens[i].attached:
        return i + 1
    if i + 1 < len(tokens) and tokens[i + 1].kind == "word":
        return i + 2
    return i + 1


def _skip_redirects(tokens, i):
    """The first index at or after `i` that is no redirect.

    A redirect is not argv, wherever it sits in a simple
    command: before the command word, between a prefix and
    its flag, or before a lookup operand.
    """
    while i < len(tokens) and tokens[i].kind == "redirect":
        i = _skip_redirect(tokens, i)
    return i


def _argv_words(tokens):
    """The word tokens of one simple command, redirects out.

    Stops at the first operator, so words of a following
    command are not operands of this one.
    """
    words = []
    i = 0
    while i < len(tokens):
        i = _skip_redirects(tokens, i)
        if i >= len(tokens) or tokens[i].kind != "word":
            break
        words.append(tokens[i])
        i += 1
    return words


def _after_flag_arg(tokens, i):
    """The index after the flag at `i` and its argument.

    The argument is the next argv word, so a redirect
    between the flag and its argument is skipped.
    """
    arg = _skip_redirects(tokens, i + 1)
    if arg < len(tokens) and tokens[arg].kind == "word":
        return arg + 1
    return i + 1


def _lookup_masks(named, external_only):
    """True when a lookup naming `named` exits 0 and masks.

    A path-spelled operand counts by its basename: whether
    `./true` exists is not visible to the scan.
    """
    if "/" in named:
        return named.rsplit("/", 1)[-1] in _MASKING_WORDS
    words = _EXTERNAL_MASKING_WORDS if external_only else _MASKING_WORDS
    return named in words


def _lookup_name_impossible(named, external_only, hash_tool=False):
    """True when a lookup operand cannot name a command.

    An empty word and a directory spelling (a trailing
    slash, a `.`/`..` basename, a bare `..`, and a bare
    `.` in a PATH-only lookup, where the builtin is not
    found) name nothing a lookup can succeed on. `hash`
    records a slash name as given, so only an empty word
    and a bare `..` are impossible there. A dash spelling
    is positional (an option before the first operand, a
    name after it or after `--`) and is judged by the
    caller, which sees the position.
    """
    if named == "":
        return True
    if hash_tool:
        return named == ".."
    if named.endswith("/"):
        return True
    if named.rsplit("/", 1)[-1] in (".", ".."):
        return "/" in named or named == ".." or external_only
    return False


class _Resolved:
    """The command a command position resolves to.

    `word` is the decoded command word (None for a
    `command -v`/`-V` lookup, whose masking named word,
    first named word when none masks, or empty string when
    it names no word, is `lookup`), `raw` its raw
    spelling, `end` the offset just past it, `args` the
    tokens after it, `lookup_failed` whether a lookup or
    prefix flag is invalid so nothing runs, and `negated`
    whether a `!` prefix inverts it.
    """

    __slots__ = (
        "word",
        "raw",
        "end",
        "_args",
        "_arg_tokens",
        "_arg_start",
        "lookup",
        "lookup_failed",
        "negated",
    )

    def __init__(
        self, word, raw, end, args, lookup=None, lookup_failed=False,
        negated=False, arg_start=None,
    ):
        self.word = word
        self.raw = raw
        self.end = end
        if arg_start is None:
            self._args = args
            self._arg_tokens = None
            self._arg_start = 0
        else:
            self._args = None
            self._arg_tokens = args
            self._arg_start = arg_start
        self.lookup = lookup
        self.lookup_failed = lookup_failed
        self.negated = negated

    @property
    def args(self):
        if self._args is None:
            self._args = self._arg_tokens[self._arg_start :]
        return self._args

    @property
    def rest(self):
        return "".join(" " + token.raw for token in self.args)


def _split_string_tokens(text, end):
    """Synthetic word tokens for an `env -S` split string.

    The split string is argv, not shell: it word-splits
    with quote and escape handling, and the words that
    follow it on the `env` line are appended by the
    caller. Synthetic tokens end where the split-string
    argument ends, so offsets after it stay true.
    """
    text = text.split("\\c")[0]
    try:
        words = shlex.split(text, posix=True)
    except ValueError:
        words = text.split()
    return [_Token("word", word, end, end) for word in words]


_SIGNALS = {
    "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "IOT", "BUS",
    "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM",
    "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN",
    "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH",
    "IO", "PWR", "SYS", "RTMIN", "RTMAX", "CLD", "POLL",
}
_ENV_LONG = {
    "ignore-environment": "none",
    "null": "none",
    "unset": "required",
    "chdir": "required",
    "split-string": "required",
    "argv0": "required",
    "block-signal": "optional",
    "default-signal": "optional",
    "ignore-signal": "optional",
    "list-signal-handling": "none",
    "debug": "none",
    "help": "none",
    "version": "none",
}
_XARGS_LONG = {
    "arg-file": "required",
    "delimiter": "required",
    "eof": "optional",
    "replace": "optional",
    "max-lines": "optional",
    "max-args": "required",
    "max-procs": "required",
    "max-chars": "required",
    "null": "none",
    "no-run-if-empty": "none",
    "verbose": "none",
    "interactive": "none",
    "exit": "none",
    "open-tty": "none",
    "process-slot-var": "required",
    "show-limits": "none",
    "help": "none",
    "version": "none",
}


def _long_option(word, table):
    """(name, attached value) for a GNU long option, or None.

    Unique abbreviations count; ambiguous or unknown
    spellings do not.
    """
    if not word.startswith("--") or word == "--":
        return None
    name, eq, value = word[2:].partition("=")
    if name in table:
        return name, value if eq else None
    matches = [key for key in table if key.startswith(name)]
    if len(matches) == 1:
        return matches[0], value if eq else None
    return None


def _signal_valid(value):
    if value == "":
        return True
    for part in value.split(","):
        if part == "":
            continue
        name = part.upper()
        if name.startswith("SIG"):
            name = name[3:]
        if name in _SIGNALS:
            continue
        match = re.fullmatch(r"RTMIN(?:\+(\d+))?", name)
        if match and (match.group(1) is None or int(match.group(1)) <= 30):
            continue
        match = re.fullmatch(r"RTMAX(?:-(\d+))?", name)
        if match and (match.group(1) is None or int(match.group(1)) <= 30):
            continue
        if (part.isascii() and part.isdigit()) and 1 <= int(part) <= 64:
            continue
        match = re.fullmatch(r"RTMIN\+(\d+)", part)
        if match and int(match.group(1)) <= 30:
            continue
        match = re.fullmatch(r"RTMAX-(\d+)", part)
        if match and int(match.group(1)) <= 30:
            continue
        return False
    return True


def _parse_env_args(tokens, i):
    """(status, index) parsing env arguments from index i.

    Status is "command" (index at the command word),
    "operandless" (valid, exits 0), or "invalid".
    """
    chdir = False
    seen_assignment = False
    null_flag = False
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        if token.kind != "word":
            return "command", i, tokens
        word = token.word
        if _ASSIGNMENT_RE.match(token.raw):
            seen_assignment = True
            i += 1
            continue
        if seen_assignment:
            return ("invalid" if null_flag else "command"), i, tokens
        if word == "--":
            i += 1
            break
        if word == "-":
            i += 1
            continue
        long = _long_option(word, _ENV_LONG)
        if long is not None:
            name, value = long
            kind = _ENV_LONG[name]
            if kind == "none" and value is not None:
                return "invalid", i, tokens
            if name in ("help", "version", "list-signal-handling"):
                if any(t.kind == "word" for t in tokens[i + 1 :]):
                    return "command", i + 1, tokens
                return "operandless", i, tokens
            if name == "null":
                null_flag = True
            if name in ("unset", "argv0", "chdir") and (
                value == ""
                or (
                    value is None
                    and i + 1 < len(tokens)
                    and tokens[i + 1].word == ""
                )
            ):
                return "invalid", i, tokens
            if kind == "required" and value is None:
                j = i + 1
                while j < len(tokens) and tokens[j].kind == "redirect":
                    j = _skip_redirect(tokens, j)
                if j >= len(tokens):
                    return "invalid", i, tokens
                value = tokens[j].word
                i = j
            if name == "chdir":
                chdir = True
            if name == "split-string":
                split_tokens = _split_string_tokens(value, token.end)
                tokens = list(tokens)
                tokens[i : i + 1] = split_tokens
                continue
            if name in ("block-signal", "default-signal",
                        "ignore-signal"):
                if value is not None and not _signal_valid(value):
                    return "invalid", i, tokens
            i += 1
            continue
        if word.startswith("--"):
            return "invalid", i, tokens
        cluster = re.fullmatch(r"-([i0v]*)([uCSa])?(.*)", word, re.DOTALL)
        if cluster and (cluster.group(1) or cluster.group(2)):
            if "0" in cluster.group(1):
                null_flag = True
            letter, attached = cluster.group(2), cluster.group(3)
            if letter is None:
                if attached:
                    return "invalid", i, tokens
                i += 1
                continue
            if letter == "S":
                if attached:
                    split = attached
                    consumed = 1
                elif i + 1 < len(tokens):
                    split = tokens[i + 1].word
                    consumed = 2
                else:
                    return "invalid", i, tokens
                tokens = list(tokens)
                tokens[i : i + consumed] = _split_string_tokens(
                    split, token.end
                )
                continue
            if attached:
                i += 1
            else:
                j = i + 1
                while j < len(tokens) and tokens[j].kind == "redirect":
                    j = _skip_redirect(tokens, j)
                if j >= len(tokens):
                    return "invalid", i, tokens
                if tokens[j].word == "" and letter in "uaC":
                    return "invalid", i, tokens
                i = j + 1
            if letter == "C":
                chdir = True
            continue
        if word.startswith("-"):
            return "invalid", i, tokens
        return ("invalid" if null_flag else "command"), i, tokens
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        if token.kind == "word" and _ASSIGNMENT_RE.match(token.raw):
            i += 1
            continue
        return ("invalid" if null_flag else "command"), i, tokens
    return ("invalid" if chdir else "operandless"), i, tokens


def _parse_xargs_args(tokens, i):
    """(status, index) parsing xargs arguments from index i."""
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        if token.kind != "word":
            return "command", i
        word = token.word
        if word == "--":
            i += 1
            break
        long = _long_option(word, _XARGS_LONG)
        if long is not None:
            name, value = long
            kind = _XARGS_LONG[name]
            if kind == "none" and value is not None:
                return "invalid", i
            if name in ("help", "version", "show-limits"):
                if any(t.kind == "word" for t in tokens[i + 1 :]):
                    return "command", i + 1
                return "operandless", i
            if kind == "required" and value is None:
                j = i + 1
                while j < len(tokens) and tokens[j].kind == "redirect":
                    j = _skip_redirect(tokens, j)
                if j >= len(tokens):
                    return "invalid", i
                value = tokens[j].word
                i = j
            if name in ("max-args", "max-chars",
                        "max-lines") and value is not None:
                if not re.fullmatch(r"\+?\d+", value) or int(value) == 0:
                    return "invalid", i
                if name == "max-chars" and int(value) < 1:
                    return "invalid", i
            if name == "max-procs" and value is not None:
                if not re.fullmatch(r"\+?\d+", value) or int(value) > 2147483647:
                    return "invalid", i
            if name == "delimiter" and value is not None:
                if len(value) != 1 and not re.fullmatch(r"\\(?:[abefnrtv0\\]|x[0-9a-fA-F]{1,2})", value):
                    return "invalid", i
            if name in ("arg-file", "process-slot-var") and value == "":
                return "invalid", i
            i += 1
            continue
        if word.startswith("--"):
            return "invalid", i
        if word.startswith("-") and word != "-":
            at = 1
            while at < len(word):
                letter = word[at]
                if letter in "0rtpxo":
                    at += 1
                    continue
                if letter in "adEILnPs":
                    attached = word[at + 1 :]
                    if attached:
                        value = attached
                        at = len(word)
                    else:
                        j = i + 1
                        while j < len(tokens) and tokens[j].kind == "redirect":
                            j = _skip_redirect(tokens, j)
                        if j >= len(tokens):
                            return "invalid", i
                        value = tokens[j].word
                        i = j
                        at = len(word)
                    if letter in "nsL" and (
                        not re.fullmatch(r"\+?\d+", value)
                        or int(value) == 0
                        or (letter == "s" and int(value) < 1)
                    ):
                        return "invalid", i
                    if letter == "P" and (
                        not re.fullmatch(r"\+?\d+", value)
                        or int(value) > 2147483647
                    ):
                        return "invalid", i
                    if letter == "d" and len(value) != 1 and not re.fullmatch(
                        r"\\(?:[abefnrtv0\\]|x[0-9a-fA-F]{1,2})", value
                    ):
                        return "invalid", i
                    continue
                if letter in "lie":
                    # Optional argument, attached only.
                    at = len(word)
                    continue
                return "invalid", i
            i += 1
            continue
        return "command", i
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        return "command", i
    return "operandless", i


def _resolve_command(tokens, i):
    """The command at command position `i`, as a _Resolved.

    Assignment, redirect, and keyword prefixes keep command
    position; `command`/`builtin`/`exec`/`env`/`xargs`/`time`
    prefixes are consumed with their flags, so the word that
    actually runs is returned. `env -S`/`--split-string`
    splices its split argv in place of the flag, so the
    command inside the split string resolves the same way,
    with the remaining `env` arguments appended. A `((`
    arithmetic head returns its first paren token. None
    when no command runs there; a `command -v curl` lookup
    returns a _Resolved with `lookup` set and no word,
    since it only prints a path.
    """
    negated = False
    context = "shell"  # shell, external, or builtin
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        if token.kind == "op":
            if token.raw == "(":
                if i + 1 < len(tokens) and tokens[i + 1].raw == "(":
                    return _Resolved("(", "(", token.end, tokens, negated=negated, arg_start=i + 1)
                i += 1
                continue
            return None
        word = token.word
        base = word.rsplit("/", 1)[-1]
        path_spelled = "/" in word
        if word in _COMMAND_KEYWORDS or word == "{":
            if context != "shell":
                return _Resolved(
                    None, token.raw, token.end, tokens,
                    lookup_failed=True, negated=negated, arg_start=i + 1,
                )
            if word == "!":
                negated = not negated
            i += 1
            continue
        if _ASSIGNMENT_RE.match(token.raw):
            if context != "shell":
                return _Resolved(
                    word, token.raw, token.end, tokens,
                    negated=negated, arg_start=i + 1,
                )
            i += 1
            continue
        if path_spelled and base in ("command", "builtin", "exec"):
            return _Resolved(
                None, token.raw, token.end, tokens,
                lookup_failed=True, negated=negated, arg_start=i + 1,
            )
        if base in ("env", "xargs") and context != "builtin":
            parser = _parse_env_args if base == "env" else _parse_xargs_args
            parsed = parser(tokens, i + 1)
            status, at = parsed[0], parsed[1]
            if len(parsed) > 2:
                tokens = parsed[2]
            if status == "invalid":
                return _Resolved(
                    None, token.raw, token.end, tokens,
                    lookup_failed=True, negated=negated, arg_start=i + 1,
                )
            if status == "operandless":
                return _Resolved(
                    base, token.raw, token.end, tokens,
                    negated=negated, arg_start=i + 1,
                )
            i = at
            context = "external"
            continue
        if word == "exec" and context in ("shell", "command", "builtin"):
            j = i + 1
            while j < len(tokens):
                if tokens[j].kind == "redirect":
                    j = _skip_redirect(tokens, j)
                    continue
                flag = tokens[j].word
                if flag == "--":
                    j += 1
                    break
                if re.fullmatch(r"-[cl]+", flag):
                    j += 1
                    continue
                if re.fullmatch(r"-[cl]*a.+", flag):
                    j += 1
                    continue
                if re.fullmatch(r"-[cl]*a", flag):
                    j += 1
                    while j < len(tokens) and tokens[j].kind == "redirect":
                        j = _skip_redirect(tokens, j)
                    j += 1
                    continue
                break
            if j < len(tokens):
                i = j
                context = "external"
                continue
        if word in ("command", "builtin", "exec", "time", "coproc"):
            if context not in ("shell", "command", "builtin") or (
                context == "command" and word in ("time", "coproc")
            ) or (
                context == "builtin" and word in ("time", "coproc")
            ):
                return _Resolved(
                    None, token.raw, token.end, tokens,
                    lookup_failed=True, negated=negated, arg_start=i + 1,
                )
        if word in ("[[", "case") and token.raw[:1] in ("'", '"'):
            return _Resolved(
                None, token.raw, token.end, tokens,
                lookup_failed=True, negated=negated, arg_start=i + 1,
            )
        if context in ("external", "command") and word in (
            "[[", "case", "if", "while", "until", "for", "select",
        ):
            return _Resolved(
                None, token.raw, token.end, tokens,
                lookup_failed=True, negated=negated, arg_start=i + 1,
            )
        if context == "external" and word in (
            ":", "exit", "return", "local", "export", "declare",
            "readonly", "typeset", "cd", "pwd", "jobs", "fg", "bg",
            "kill", "wait", "shift", "set", "unset", "alias",
            "unalias", "history", "fc", "getopts", "read", "trap",
            "umask", "ulimit", "hash", "type", "source", ".",
            "eval", "let", "pushd", "popd", "dirs", "suspend",
            "logout", "disown", "enable", "help", "bind",
            "complete", "compgen", "compopt", "mapfile",
            "readarray", "shopt", "caller", "break", "continue",
        ):
            return _Resolved(
                None, token.raw, token.end, tokens,
                lookup_failed=True, negated=negated, arg_start=i + 1,
            )
        if context == "builtin" and word not in (
            ":", "exit", "return", "command", "builtin", "exec",
            "echo", "printf", "true", "false", "test", "[",
            "local", "export", "declare", "readonly", "typeset",
            "cd", "pwd", "jobs", "fg", "bg", "kill", "wait",
            "shift", "set", "unset", "alias", "unalias",
            "history", "fc", "getopts", "read", "trap", "umask",
            "ulimit", "hash", "type", "source", ".", "eval",
            "let", "pushd", "popd", "dirs", "suspend", "logout",
            "disown", "enable", "help", "bind", "complete",
            "compgen", "compopt", "mapfile", "readarray",
            "shopt", "caller", "break", "continue",
        ):
            return _Resolved(
                None, token.raw, token.end, tokens,
                lookup_failed=True, negated=negated, arg_start=i + 1,
            )
        if word in ("command", "builtin"):
            context = "builtin" if word == "builtin" else "command"
            i += 1
            while True:
                i = _skip_redirects(tokens, i)
                if i >= len(tokens) or tokens[i].kind != "word":
                    break
                flag = tokens[i].word
                if flag == "--":
                    i += 1
                    break
                if not flag.startswith("-") or flag == "-":
                    break
                if word == "command" and any(mark in flag for mark in "vV"):
                    # Lookup flags (`-p`, `-v`, `-V` clusters)
                    # and `--` precede the named words, with
                    # redirects anywhere among them; every
                    # word after the first named word is an
                    # operand, and a masking operand masks
                    # wherever it sits: the lookup succeeds
                    # when any operand is found, so an
                    # impossible operand (a dash spelling
                    # in operand position, an empty word,
                    # a directory spelling) fails it only
                    # when every operand is impossible.
                    # An invalid option before any operand
                    # runs nothing; a lookup naming no word
                    # exits 0.
                    operands = []
                    dashed = False
                    failed = not re.fullmatch(r"-[pVv]+", flag)
                    for following in _argv_words(tokens[i + 1 :]):
                        named = following.word
                        if not operands and not dashed:
                            if named == "--":
                                dashed = True
                                continue
                            if re.fullmatch(r"-[pVv]+", named):
                                continue
                            if named.startswith("-") and named != "-":
                                failed = True
                                break
                        impossible = (
                            named.startswith("-")
                            or _lookup_name_impossible(
                                named, external_only=False
                            )
                        )
                        operands.append((named, impossible))
                    masking = next(
                        (
                            named
                            for named, _ in operands
                            if _lookup_masks(named, external_only=False)
                        ),
                        None,
                    )
                    if masking is not None:
                        lookup = masking
                    elif operands and all(
                        impossible for _, impossible in operands
                    ):
                        lookup = None
                        failed = True
                    else:
                        # An empty operand is not the
                        # no-word lookup: name the first
                        # non-empty operand, whose existence
                        # is not visible, or no word when
                        # there is no operand at all.
                        lookup = next(
                            (named for named, _ in operands if named),
                            "",
                        )
                    return _Resolved(
                        None,
                        token.raw,
                        token.end,
                        tokens,
                        lookup=None if failed else lookup,
                        arg_start=i + 1,
                        lookup_failed=failed,
                        negated=negated,
                    )
                if word == "builtin" or not re.fullmatch(r"-p+", flag):
                    # An invalid prefix flag runs nothing:
                    # `command -x true` does not run `true`.
                    return _Resolved(
                        None,
                        token.raw,
                        token.end,
                        tokens,
                        lookup_failed=True,
                        arg_start=i + 1,
                        negated=negated,
                    )
                i += 1
            continue
        if word == "exec":
            context = "external"
            i += 1
            while True:
                i = _skip_redirects(tokens, i)
                if i >= len(tokens) or tokens[i].kind != "word":
                    break
                flag = tokens[i].word
                if flag == "--":
                    i += 1
                    break
                if not flag.startswith("-") or flag == "-":
                    break
                if flag == "-a" or re.fullmatch(r"-[cl]+a", flag):
                    i = _after_flag_arg(tokens, i)
                elif re.fullmatch(r"-[cl]+", flag):
                    i += 1
                else:
                    return _Resolved(
                        None, token.raw, token.end, tokens,
                        lookup_failed=True, negated=negated,
                        arg_start=i + 1,
                    )
            continue
        if word == "coproc":
            i += 1
            i = _skip_redirects(tokens, i)
            # `coproc NAME command`: a name word before a
            # further command word or group is the coproc
            # name, not the command.
            if (
                i + 1 < len(tokens)
                and tokens[i].kind == "word"
                and tokens[i].word not in _MASKING_WORDS
                and tokens[i].word not in _DISPATCH_WORDS
                and tokens[i].word not in _STATUS_COMMANDS
                and tokens[i].word not in ("echo", "printf", "false")
                and (
                    tokens[i + 1].kind == "word"
                    or tokens[i + 1].raw in ("{", "(")
                )
            ):
                i += 1
            continue
        if word == "time" or (path_spelled and base == "time"):
            external_time = path_spelled
            if path_spelled:
                context = "external"
            i += 1
            seen_p = False
            while True:
                i = _skip_redirects(tokens, i)
                if i >= len(tokens) or tokens[i].kind != "word":
                    break
                flag = tokens[i].word
                if flag == "--":
                    i += 1
                    break
                if not flag.startswith("-") or flag == "-":
                    break
                if external_time:
                    long = _long_option(flag, {
                        "output": "required", "append": "none",
                        "format": "required", "portability": "none",
                        "verbose": "none", "quiet": "none",
                        "help": "none", "version": "none",
                    })
                    if long is not None:
                        name, value = long
                        if _TIME_NONE.get(name) and value is not None:
                            return _Resolved(
                                None, token.raw, token.end, tokens,
                                lookup_failed=True, negated=negated,
                                arg_start=i + 1,
                            )
                        if name in ("help", "version") and value is None:
                            return _Resolved(
                                "time", token.raw, token.end, tokens,
                                negated=negated, arg_start=i + 1,
                            )
                        i += 1
                        if value is None and name in ("output", "format"):
                            i += 1
                        continue
                    if flag.startswith("--"):
                        return _Resolved(
                            None, token.raw, token.end, tokens,
                            lookup_failed=True, negated=negated,
                            arg_start=i + 1,
                        )
                    if re.fullmatch(r"-[pvaq]+", flag):
                        i += 1
                        continue
                    if re.match(r"^-[pvaq]*[of]", flag):
                        attached = re.sub(r"^-[pvaq]*[of]", "", flag)
                        i += 1 if attached else 2
                        continue
                    break
                if flag == "-p" and not seen_p:
                    seen_p = True
                    i += 1
                    continue
                break
            continue
        return _Resolved(word, token.raw, token.end, tokens, negated=negated, arg_start=i + 1)
    return None


def _command_positions(tokens):
    """Token indexes where a command may start."""
    positions = [0]
    for at, token in enumerate(tokens):
        if token.kind == "op" and token.raw in (
            ";",
            "\n",
            "||",
            "&&",
            "|",
            "|&",
            "&",
            "(",
            ")",
            ";;",
        ):
            positions.append(at + 1)
        elif token.kind == "word" and token.word in ("{", "}"):
            positions.append(at + 1)
    return positions


def _write_out(args):
    """True when the command's arguments carry a write-out.

    `-w` in any spelling: separate, attached (`-w$fmt`), or
    in a combined short-flag cluster (`-sw`), plus
    `--write-out` separate or attached.
    """
    for token in args:
        if token.kind == "op":
            break
        if token.kind != "word":
            continue
        word = token.word
        if word == "--":
            break
        if word in ("-w", "--write-out") or word.startswith("--write-out="):
            return True
        if re.match(r"^-[A-Za-z]*w", word):
            return True
    return False


def _status_command(text):
    """(end_offset, write_out) of a curl/status command in text.

    The command word may be quoted, escaped, path-spelled, or
    behind assignment, redirect, keyword, and prefix-command
    position; an argument that merely names curl is not one.
    """
    tokens = _tokens(text)
    consumed = -1
    for position in _command_positions(tokens):
        if position <= consumed:
            continue
        resolved = _resolve_command(tokens, position)
        if resolved is None or not resolved.word:
            continue
        # Positions the resolution walked through (group
        # openers, keywords, prefixes) resolve to the same
        # command; do not resolve them again.
        while (
            consumed + 1 < len(tokens)
            and tokens[consumed + 1].start < resolved.end
        ):
            consumed += 1
        if resolved.word.rsplit("/", 1)[-1] in _STATUS_COMMANDS:
            return resolved.end, _write_out(resolved.args)
    return None


def _span_command(span_text):
    """(end_offset, write_out) when a capture runs curl/status."""
    if span_text.startswith("$(") and span_text.endswith(")"):
        inner, offset = span_text[2:-1], 2
    elif span_text.startswith("`") or span_text.startswith("\\`"):
        inner, offset = _backquote_inner(span_text), 1
    else:
        inner, offset = span_text, 0
    found = _status_command(inner)
    if not found:
        return None
    end, write_out = found
    return end + offset, bool(write_out or _STATUS_WORD_RE.search(span_text))


def _masked_inside(span_text):
    found = _span_command(span_text)
    if not found:
        return False
    inner = (
        span_text[2:-1]
        if span_text.startswith("$(")
        else _backquote_inner(span_text)
    )
    head = inner.lstrip(" \t\n")
    if re.match(r"(?:[{(!][ \t]*)?(?:coproc|!)[ \t](?!\()", head):
        # Async or negated: the capture status is not curl's.
        return True
    end, write_out = found
    original_rest = span_text[end:]
    # Blank only after the command word: operators inside a
    # nested expansion in the arguments are data, while the
    # capture itself is the scope being scanned.
    rest = _blank_operator_data(original_rest)
    compound_until = -1
    for op in re.finditer(r";;|\|\||&&|;|\n|(?<![<>&])&(?![&>])", rest):
        if op.start() < compound_until:
            continue
        if re.match(
            r"[ \t]*(?:if|while|until|for|case|select)\b",
            original_rest[op.end() :],
        ):
            terminator = re.search(
                r"\b(?:fi|done|esac)\b", rest[op.end() :]
            )
            if terminator:
                compound_until = op.end() + terminator.end()
        # A backgrounded curl loses its status to the
        # capture even with no following command.
        if op.group(0) == "&":
            return True
        # A case branch terminator ends the branch; the
        # capture keeps the branch command status.
        if op.group(0) == ";;":
            continue
        # A quoted masking word blanks out, so the following
        # content check reads the original text at the same
        # offset.
        following = original_rest[op.end() :].strip(" \t\n")
        # Closers and their redirects only end the compound
        # command; a command after them is seen at its own
        # operator.
        stripped_closer = False
        while True:
            closer = re.match(r"(?:esac|fi|done)(?![A-Za-z0-9_-])", following)
            if closer:
                stripped_closer = True
                following = following[closer.end() :].strip(" \t\n")
                continue
            if following.startswith("}"):
                stripped_closer = True
                following = following[1:].strip(" \t\n")
                continue
            if not stripped_closer:
                break
            redirect = re.match(
                r"(?:\{[^}]+\}|\d*)(?:>>|>&|<>|>\||<<<?|<&|<|>)"
                r"|&>>?",
                following,
            )
            if redirect and following[:1] in "<>&0123456789{":
                tail = following[redirect.end() :].lstrip(" \t")
                if tail[:2] in ("<(", ">("):
                    end = _expansion_paren_end(tail, 1) or 0
                    end = _word_end(tail, end)
                else:
                    end = _word_end(tail, 0)
                following = tail[end:].strip(" \t\n")
                continue
            break
        following = following.strip(" \t\n)}")
        if following.startswith(";"):
            continue
        if re.match(r"(?:if|while|until|for|case|select)\b", following):
            if _masking_rhs(following, semicolon=op.group(0) != "||"):
                return True
            continue
        if following:
            return True
    if write_out and re.search(r"(?<!\|)\|(?!\|)", rest):
        return True
    return False


_ANSI_C_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _ansi_c_decode(body):
    r"""Decode an ANSI-C quote body: the bash $'...' escapes.

    Hex (\xHH), unicode (\uHHHH, \UHHHHHHHH), octal
    (\NNN), control (\cX), and the single-letter escapes;
    an unknown escape keeps its backslash, as bash leaves it.
    """

    def replace(match):
        hex_digits = match.group(1) or match.group(2) or match.group(3)
        if hex_digits:
            try:
                return chr(int(hex_digits, 16))
            except ValueError:
                return match.group(0)
        if match.group(4):
            return chr(int(match.group(4), 8) & 0xFF)
        if match.group(5):
            return chr(ord(match.group(5).upper()) ^ 0x40)
        return _ANSI_C_ESCAPES.get(match.group(6), "\\" + match.group(6))

    return re.sub(
        r"\\x([0-9a-fA-F]{1,2})|\\u([0-9a-fA-F]{1,4})"
        r"|\\U([0-9a-fA-F]{1,8})|\\([0-7]{1,3})|\\c(.)|\\(.)",
        replace,
        body,
        flags=re.DOTALL,
    )


def _decode_word(text):
    """Decode one shell word: quotes, locale quotes, escapes.

    A locale quote `$"..."` decodes as the double-quoted
    word it runs; ANSI-C `$'...'` decodes its escapes.
    """
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "$" and text[i + 1 : i + 2] == '"':
            end = text.find('"', i + 2)
            if end == -1:
                break
            out.append(text[i + 2 : end])
            i = end + 1
            continue
        if c == "$" and text[i + 1 : i + 2] == "'":
            end = text.find("'", i + 2)
            if end == -1:
                break
            body = text[i + 2 : end]
            out.append(_ansi_c_decode(body))
            i = end + 1
            continue
        if c in "'\"":
            end = text.find(c, i + 1)
            if end == -1:
                break
            out.append(text[i + 1 : end])
            i = end + 1
            continue
        if c == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _lookup_masking(tool, args):
    """Whether a `type`/`which`/`hash` lookup masks.

    True when it exits 0 naming a masking word (or, for
    `type`/`hash`, naming no word, and for a `hash -p`
    assignment naming a word), False when it cannot
    succeed (an invalid `type`/`hash` flag, a `hash`
    delete/print operand, a `hash -p` assignment with no
    name, a builtin-only operand in a PATH-only
    `which`/`type -P` lookup, a dash-spelled, empty, or
    directory operand, `which` naming no word), and None
    when it names only other words, whose existence the
    scan cannot see. A dash spelling is an operand the
    lookup cannot find after the first operand or after
    `--`, and a bare `-` is one anywhere; `which` still
    parses options after an operand, so a dash spelling
    there is an option, not a name, until a `--` there
    ends the options. A `hash -p` assignment name is
    exempt: it succeeds whatever the name is. Redirects
    among the flags and operands are not argv. `which`
    flags are not validated: GNU `which` still looks
    the word up after an invalid option, and `-s` is
    the BSD silent flag.
    """
    operands = []
    dashed = False
    dash_impossible = False
    external_only = tool == "which"
    hash_flags = ""
    words = [token.word for token in _argv_words(args)]
    if tool == "which" and words and words[0] in (
        "--help", "--version", "-v",
    ):
        return True
    at = 0
    while at < len(words):
        named = words[at]
        at += 1
        if not operands and not dashed and named.startswith("-") and named != "-":
            if named == "--":
                dashed = True
                continue
            if tool == "type":
                if not re.fullmatch(r"-[afpPt]+", named):
                    return False
                external_only = external_only or "P" in named
            elif tool == "hash":
                # `l`/`r`/`d`/`t` are flags; `p` takes the
                # rest of the cluster, or the next word, as
                # the pathname to hash under. Options keep
                # parsing after the pathname until the
                # first name.
                cluster = named[1:]
                for offset, flag in enumerate(cluster):
                    if flag in "lrdt":
                        hash_flags += flag
                        continue
                    if flag != "p":
                        return False
                    hash_flags += flag
                    if offset + 1 == len(cluster):
                        if at >= len(words):
                            return False
                        at += 1
                    break
            continue
        if named.startswith("-") and (
            named == "-" or dashed or (tool != "which" and operands)
        ):
            dash_impossible = True
        operands.append(named)
        if tool == "which" and named == "--":
            dashed = True
    if tool == "hash":
        if "t" in hash_flags:
            return False
        if "p" in hash_flags:
            # An assignment succeeds with a name to hash
            # under, whatever the name is, and fails
            # without one.
            return bool(operands)
        if "d" in hash_flags:
            return False
    if not operands:
        return tool != "which"
    if dash_impossible or any(
        _lookup_name_impossible(
            named, external_only, hash_tool=tool == "hash"
        )
        for named in operands
    ):
        return False
    if external_only and any(
        named in _MASKING_WORDS - _EXTERNAL_MASKING_WORDS for named in operands
    ):
        # A builtin-only operand cannot be found on PATH,
        # so the lookup fails however many other words it
        # names. A path-spelled operand is not in the set:
        # whether the path exists is not visible.
        return False
    if any(_lookup_masks(named, external_only) for named in operands):
        return True
    return None


def _prefix_operandless(word, tokens, i):
    """True/False for operandless prefix, None with a command."""
    if word == "env":
        status, at, parsed = _parse_env_args(tokens, i)
        if status == "command":
            return _operandless_masking(parsed, at, context="external")
        return {"operandless": True, "invalid": False}.get(status)
    if word == "xargs":
        status, at = _parse_xargs_args(tokens, i)
        if status == "command":
            return _operandless_masking(tokens, at, context="external")
        return {"operandless": True, "invalid": False}.get(status)
    seen_p = False
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        if token.kind != "word":
            return None
        flag = token.word
        if word in ("command", "builtin"):
            if flag == "--":
                i += 1
                break
            if re.fullmatch(r"-[pvV]+", flag):
                i += 1
                continue
            return _operandless_masking(
                tokens, i,
                context="builtin" if word == "builtin" else "command",
            )
        if word == "exec":
            if flag == "--":
                i += 1
                break
            cluster = re.fullmatch(r"-([cl]*)(a)?(.*)", flag)
            if cluster and (cluster.group(1) or cluster.group(2)):
                if cluster.group(2):
                    if cluster.group(3):
                        i += 1
                    else:
                        j = i + 1
                        while j < len(tokens) and tokens[j].kind == "redirect":
                            j = _skip_redirect(tokens, j)
                        if j >= len(tokens):
                            return False
                        i = j + 1
                else:
                    i += 1
                continue
            return _operandless_masking(tokens, i, context="external")
        if word == "time":
            if flag == "--":
                i += 1
                break
            if flag == "-p" and not seen_p:
                seen_p = True
                i += 1
                continue
            return _operandless_masking(tokens, i)
        return None
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        return _operandless_masking(tokens, i)
    return True


def _operandless_masking(tokens, start=0, context="shell"):
    """True when tokens run no command and exit 0, else None.

    Redirect-only and prefix-only commands (`|| >/dev/null`,
    `|| env`, `|| command env`, `|| xargs`) succeed with no
    operand, masking like `true`. Assignment-only fallback
    (`|| code=000`, with or without a redirect) is not
    operandless masking. Path-spelled builtin-only prefixes
    and external `time` wordless do not exit 0.
    """
    negated = False
    saw_wordless = False
    i = start
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            saw_wordless = True
            i = _skip_redirect(tokens, i)
            continue
        if token.kind == "op" and token.raw in (";", "\n"):
            i += 1
            continue
        if token.kind == "word" and token.word == "!":
            negated = not negated
            i += 1
            continue
        if token.kind == "word" and _ASSIGNMENT_RE.match(token.raw):
            if not any(
                item.kind == "word"
                and item.word.rsplit("/", 1)[-1]
                in ("env", "command", "builtin", "exec", "time", "xargs")
                for item in tokens[i + 1 :]
            ):
                return None
            rest = _operandless_masking(tokens, i + 1)
            return rest if rest is not None and not negated else None
        break
    if i >= len(tokens):
        return True if saw_wordless and not negated else None
    head = tokens[i]
    if head.kind == "word":
        head_word = head.word.rsplit("/", 1)[-1]
        path_spelled = "/" in head.word
        if path_spelled and head_word in ("command", "builtin", "exec"):
            return False
        if path_spelled and head_word == "time":
            # External time wordless exits 125; with a
            # command it runs the command. --help/--version
            # exit 0.
            following = [
                token.word for token in tokens[i + 1 :] if token.kind == "word"
            ]
            long = _long_option(following[0], {
                "output": "required", "append": "none",
                "format": "required", "portability": "none",
                "verbose": "none", "quiet": "none",
                "help": "none", "version": "none",
            }) if following else None
            if long and long[0] in ("help", "version") and long[1] is None:
                return not negated
            if following and following[0].startswith("--") and (
                long is None or long[1] is not None
            ):
                return False
            result = _prefix_operandless("time", tokens, i + 1)
            return False if result else result
        if context == "external" and head_word in (
            "command", "builtin", "exec", "time", "coproc",
        ):
            return False
        if context == "builtin" and head_word in ("env", "xargs", "time"):
            return False
        if context == "command" and head_word in ("time", "coproc"):
            return False
        if head_word in ("env", "command", "builtin", "exec", "time", "xargs"):
            result = _prefix_operandless(head_word, tokens, i + 1)
            if result is None:
                return None
            return result and not negated
    resolved = _resolve_command(tokens, i)
    if resolved is None:
        return True if not negated else None
    if resolved.lookup_failed:
        return False
    return None


def _list_masking(tokens, semicolon):
    """True/False/None: list always exits 0 / nonzero / either."""
    head_words = [token.word for token in tokens if token.kind == "word"]
    probe = head_words[1:] if head_words[:1] == ["!"] else head_words
    if probe and probe[0] in (
        "if", "while", "until", "for", "case", "select",
    ) and head_words and head_words[-1] in ("fi", "done", "esac"):
        compound = _compound_masking(tokens, semicolon)
        if compound is not None:
            return compound
    segments = []
    ops = []
    current = []
    depth = 0
    for token in tokens:
        if token.raw in ("{", "("):
            depth += 1
        elif token.raw in ("}", ")"):
            depth -= 1
        if depth == 0 and token.kind == "op" and token.raw in (
            "||", "&&", "|", "&", ";", "\n",
        ):
            segments.append(current)
            ops.append(token.raw)
            current = []
        else:
            current.append(token)
    segments.append(current)
    outcomes = []
    for segment in segments:
        words = [token.word for token in segment if token.kind == "word"]
        text = " ".join(token.raw for token in segment)
        if not text.strip():
            outcomes.append({True})
        elif words == ["false"] or words == ["!", "true"]:
            outcomes.append({False})
        elif _masking_rhs(text, semicolon):
            outcomes.append({True})
        else:
            outcomes.append({True, False})
    possible = outcomes[0]
    for op, outcome in zip(ops, outcomes[1:]):
        nxt = set()
        for prev in possible:
            runs = (
                op in (";", "\n", "|", "&")
                or (op == "||" and not prev)
                or (op == "&&" and prev)
            )
            if op == "&":
                nxt.add(True)
            elif runs:
                nxt |= outcome
            else:
                nxt.add(prev)
        possible = nxt
    if possible == {True}:
        return True
    if possible == {False}:
        return False
    return None


def _compound_masking(tokens, semicolon):
    """Masking for if/while/until/for/case RHS, or None."""
    words = [token.word for token in tokens if token.kind == "word"]
    if tokens and tokens[0].raw[:1] in ("'", '"'):
        return None
    if words and words[0] == "!":
        inner = _compound_masking(tokens[1:], semicolon)
        return None if inner is None else not inner
    if words and words[0] == "select":
        raw = " ".join(token.raw for token in tokens)
        if "</dev/null" in raw.replace(" ", ""):
            return False
        if "<<<" not in raw:
            return None
        words = ["for"] + words[1:]
        tokens = [_Token("word", "for", "for", 0, 3)] + list(tokens[1:])
    if not words or words[0] not in ("if", "while", "until", "for", "case"):
        return None
    segments = []
    terminators = []
    current = []
    depth = 0
    for token in tokens:
        if token.raw in ("{", "("):
            depth += 1
        elif token.raw in ("}", ")"):
            depth = max(0, depth - 1)
        if depth == 0 and token.kind == "op" and token.raw in (
            ";", "\n", ";;", ";&", ";;&",
        ):
            segments.append(current)
            terminators.append(token.raw)
            current = []
        else:
            current.append(token)
    segments.append(current)
    seg_words = [
        [token.word for token in segment if token.kind == "word"]
        for segment in segments
    ]

    def segment_masks(segment):
        return _list_masking(segment, semicolon) is True

    def body_masks(body):
        if not body:
            return False
        joined = []
        for segment in body:
            if joined:
                joined.append(_Token("op", ";", ";", 0, 1))
            joined.extend(segment)
        if _list_masking(joined, semicolon) is True:
            return True
        head = joined[0].raw if joined else ""
        if head in ("{", "("):
            text = " ".join(token.raw for token in joined)
            return _masking_rhs(text, semicolon) or bool(
                re.search(r"\bbreak\b[^;]*;\s*[})]\s*$", text)
            )
        return False

    def literal(segment_words, segment=None):
        rest = segment_words[1:]
        if segment is not None:
            raw = " ".join(token.raw for token in segment[1:])
            match = re.fullmatch(r"\(\s*\(\s*(-?\d+)\s*\)\s*\)", raw)
            if match:
                return int(match.group(1)) != 0
        if rest == ["true"] or rest == [":"]:
            return True
        if rest == ["false"]:
            return False
        if rest == ["!", "true"]:
            return False
        if rest == ["!", "false"]:
            return True
        text = " ".join(rest)
        match = re.fullmatch(r"\(\(\s*(-?\d+)\s*\)\)", text)
        if match:
            return int(match.group(1)) != 0
        match = re.fullmatch(
            r"(?:\[\[|\[|test)\s+(\S+)\s*(==?|!=)\s*(\S+)\s*(?:\]\]|\])?",
            text,
        )
        if match:
            return (match.group(1) == match.group(3)) == (match.group(2) != "!=")
        if rest in (["{", "true"], ["{", "true", "}"], ["command", "-v", "true"]):
            return True
        if rest in (["{", "false"], ["{", "false", "}"], ["command", "-v", "false"]):
            return False
        return None

    head = words[0]
    if head in ("if", "while", "until"):
        cond = literal(seg_words[0], segments[0])
        body = []
        else_body = []
        elif_branches = []
        phase = "cond"
        for segment, segment_words in zip(segments, seg_words):
            first = segment_words[0] if segment_words else ""
            if first == "elif":
                elif_branches.append((literal(segment_words), []))
                phase = "elif-cond"
                continue
            if first == "then" or first == "do":
                phase = "body"
                segment = segment[1:] if segment else segment
                if segment:
                    if elif_branches:
                        elif_branches[-1][1].append(segment)
                    else:
                        body.append(segment)
                continue
            if first == "else":
                phase = "else"
                segment = segment[1:] if segment else segment
                if segment:
                    else_body.append(segment)
                continue
            if first in ("fi", "done"):
                phase = "end"
                continue
            if phase == "body" and segment:
                if elif_branches:
                    elif_branches[-1][1].append(segment)
                else:
                    body.append(segment)
            elif phase == "else" and segment:
                else_body.append(segment)
        body_masks_value = bool(body) and (
            body_masks(body)
            or (
                head in ("while", "until")
                and [t.word for t in body[-1] if t.kind == "word"][:1]
                == ["break"]
            )
        )
        else_masks = bool(else_body) and segment_masks(else_body[-1])
        if head == "if":
            branches = [(cond, body)] + elif_branches
            for branch_cond, branch_body in branches:
                branch_masks = body_masks(branch_body)
                if branch_cond is True:
                    return branch_masks
                if branch_cond is None:
                    return branch_masks and (
                        else_masks or not else_body
                    ) and all(
                        bool(other) and segment_masks(other[-1])
                        for _cond, other in branches
                    )
            return else_masks if else_body else True
        if head == "while" and cond is False:
            return True
        if head == "until" and cond is True:
            return True
        return body_masks_value
    if head == "for":
        header = seg_words[0]
        if re.search(r"\(\s*\(\s*[^;]*;\s*(?:0|[A-Za-z_]\w*\s*<\s*0)\s*;", " ".join(
            token.raw for token in segments[0]
        )):
            return True
        body = []
        phase = "header"
        for segment, segment_words in zip(segments, seg_words):
            first = segment_words[0] if segment_words else ""
            if first == "do":
                phase = "body"
                segment = segment[1:] if segment else segment
                if segment:
                    body.append(segment)
                continue
            if first == "done":
                phase = "end"
                continue
            if phase == "body" and segment:
                body.append(segment)
        if "in" in header and header.index("in") == len(header) - 1:
            return True
        if not body:
            return False
        last_words = [token.word for token in body[-1] if token.kind == "word"]
        if last_words and last_words[0] == "break":
            return True
        if last_words and last_words[0] == "continue":
            return len(body) < 2 or segment_masks(body[-2])
        return body_masks(body)
    # case subject in pattern) body ;; esac
    subject = words[1] if len(words) > 1 else ""
    branches = []
    current_pattern = None
    current_body = []
    current_fallthrough = ""
    nested_case = 0
    for at, (segment, segment_words) in enumerate(zip(segments, seg_words)):
        text = " ".join(token.raw for token in segment)
        if segment_words and segment_words[0] == "case":
            match = re.search(r"\bin\b\s*(.*)$", text)
            rest = match.group(1) if match else ""
        else:
            rest = text
        if segment_words and segment_words[0] == "esac":
            if nested_case:
                nested_case -= 1
                current_body.append(segment)
                continue
            if current_pattern is not None:
                branches.append(
                    (current_pattern, current_body, current_fallthrough)
                )
            break
        if ")" in rest:
            pattern, _, body_text = rest.partition(")")
            if current_pattern is not None:
                branches.append(
                    (current_pattern, current_body, current_fallthrough)
                )
            current_pattern = pattern.strip()
            body_tokens = []
            seen_paren = False
            for token in segment:
                if seen_paren:
                    body_tokens.append(token)
                elif token.raw == ")":
                    seen_paren = True
            current_body = [body_tokens] if body_tokens else []
            nested_case = body_text.count("case ") - body_text.count(
                "esac"
            )
            current_fallthrough = (
                terminators[at]
                if at < len(terminators) and terminators[at] in (";&", ";;&")
                else ""
            )
        elif current_pattern is not None and rest.strip():
            current_body.append(segment)
            if at < len(terminators) and terminators[at] in (";&", ";;&"):
                current_fallthrough = terminators[at]
    if not branches:
        return None

    literal_subject = bool(subject) and not re.search(
        r"[$`'\"\\]", subject
    )
    outcome_cache = {}

    def branch_outcome(at):
        if at in outcome_cache:
            return outcome_cache[at]
        chain = []
        while True:
            _pattern, body, fallthrough = branches[at]
            if not body:
                outcome = True
            else:
                joined = []
                for part in body:
                    if joined:
                        joined.append(_Token("op", ";", ";", 0, 1))
                    joined.extend(part)
                outcome = _list_masking(joined, semicolon)
            chain.append((at, outcome))
            if fallthrough == ";;&" and not literal_subject:
                nxt = at + 1
                while nxt < len(branches):
                    alternatives = [
                        part.strip()
                        for part in branches[nxt][0].split("|")
                    ]
                    if "*" in alternatives:
                        break
                    nxt += 1
                if nxt < len(branches):
                    at = nxt
                    if at in outcome_cache:
                        outcome = outcome_cache[at]
                        break
                    continue
                break
            if fallthrough == ";;&" and literal_subject:
                nxt = at + 1
                while nxt < len(branches):
                    alternatives = [
                        part.strip()
                        for part in branches[nxt][0].split("|")
                    ]
                    if subject in alternatives or "*" in alternatives:
                        break
                    nxt += 1
                if nxt < len(branches):
                    at = nxt
                    if at in outcome_cache:
                        outcome = outcome_cache[at]
                        break
                    continue
                break
            if fallthrough == ";&" and at + 1 < len(branches):
                at += 1
                if at in outcome_cache:
                    outcome = outcome_cache[at]
                    break
                continue
            break
        for index, _outcome in chain:
            outcome_cache[index] = outcome
        return outcome

    star_blocked = []
    blocked = False
    for pattern, _body, fallthrough in branches:
        star_blocked.append(blocked)
        alternatives = [part.strip() for part in pattern.split("|")]
        if "*" in alternatives and fallthrough == "":
            blocked = True

    def reachable(at):
        return not star_blocked[at]

    def branch_masks(body):
        return not body or _list_masking(
            _tokens(body[-1]), semicolon
        ) is True

    for at, (pattern, body, _fallthrough) in enumerate(branches):
        alternatives = [part.strip() for part in pattern.split("|")]
        if literal_subject and all(
            not re.search(r"[*?\[\]\\]", alt) for alt in alternatives
        ):
            if subject in alternatives:
                return branch_outcome(at)
            continue
        if "*" in alternatives:
            if literal_subject:
                return branch_outcome(at)
            return branch_outcome(at) is True and all(
                branch_outcome(other) is True
                for other in range(len(branches))
                if reachable(other)
            )
    if literal_subject:
        return True
    # No match exits 0, so every branch masking (empty
    # branches included) makes the case always mask.
    return all(
        branch_outcome(at) is True
        for at in range(len(branches))
        if reachable(at)
    )


def _masking_rhs(rhs, semicolon):
    """True when the command after || or ; masks a status.

    The masking word resolves through the same assignment,
    redirect, and prefix spellings as any command word; a
    brace or subshell group masks when its last command does.
    """
    tokens = _tokens(rhs)
    if not tokens:
        return False
    if tokens[0].raw[:1] in ("'", '"') and tokens[0].word in (
        "!", "coproc", "while", "until", "for", "case", "if",
        "select", "function",
    ):
        return False
    if tokens[-1].raw == "&":
        return len(tokens) > 1
    and_at = None
    depth = 0
    for at, token in enumerate(tokens):
        if token.raw in ("{", "("):
            depth += 1
        elif token.raw in ("}", ")"):
            depth = max(0, depth - 1)
        elif depth == 0 and token.kind == "op" and token.raw == "&&":
            and_at = at
    if and_at is not None:
        return _masking_rhs(
            " ".join(token.raw for token in tokens[and_at + 1 :]),
            semicolon,
        )
    pipe_at = None
    depth = 0
    case_pattern = False
    for at, token in enumerate(tokens):
        if token.word == "case":
            case_pattern = True
        elif token.raw == ")" and case_pattern:
            case_pattern = False
        if token.raw in ("{", "("):
            depth += 1
        elif token.raw in ("}", ")"):
            depth = max(0, depth - 1)
        elif (
            depth == 0
            and not case_pattern
            and token.kind == "op"
            and token.raw in ("|", "|&")
        ):
            pipe_at = at
    if pipe_at is not None:
        last = " ".join(token.raw for token in tokens[pipe_at + 1 :])
        if _masking_rhs(last, semicolon):
            return True
        first = " ".join(token.raw for token in tokens[:pipe_at])
        last_words = [
            token.word for token in tokens[pipe_at + 1 :]
            if token.kind == "word"
        ]
        if last_words[:1] in (["false"], ["exit"], ["return"]):
            return False
        first_words = [
            token.word for token in tokens[:pipe_at] if token.kind == "word"
        ]
        if first_words[:1] and first_words[0] in ("echo", "printf", "true", ":"):
            return True
        return _masking_rhs(first, semicolon)
    if _ASSIGNMENT_RE.match(tokens[0].raw) and len(tokens) > 1 and (
        tokens[1].raw == ";"
        or tokens[1].word in ("if", "while", "until", "for", "case", "select")
    ):
        return False
    if tokens[0].word == "!" and len(tokens) > 1:
        inner_words = [
            token.word for token in tokens[1:] if token.kind == "word"
        ]
        if tokens[1].raw in ("{", "(") or (
            inner_words
            and inner_words[0]
            in ("if", "while", "until", "for", "case", "coproc")
        ):
            inner = " ".join(token.raw for token in tokens[1:])
            return not _masking_rhs(inner, semicolon)
    head_words = [token.word for token in tokens if token.kind == "word"]
    probe = head_words[1:] if head_words[:1] == ["!"] else head_words
    if (
        tokens
        and tokens[0].raw != "("
        and probe
        and probe[0] in ("if", "while", "until", "for", "case")
    ):
        compound = _compound_masking(tokens, semicolon)
        if compound is not None:
            return compound
    # Unwrap brace/subshell groups iteratively over token
    # ranges: a group masks when its last command does.
    # Matching closers and operator boundaries by depth are
    # located in one pass, so deep nesting stays linear.
    match = {}
    stack = []
    depths = []
    ops_by_depth = {}
    depth = 0
    case_depth = 0
    for at, token in enumerate(tokens):
        depths.append(depth)
        if token.kind == "word" and token.word == "case":
            case_depth += 1
        elif token.kind == "word" and token.word == "esac":
            case_depth = max(0, case_depth - 1)
        if token.raw in ("{", "("):
            stack.append((at, case_depth))
            depth += 1
        elif token.raw == ")" and (
            not stack or case_depth > stack[-1][1]
        ):
            pass
        elif token.raw in ("}", ")"):
            depth -= 1
            if stack:
                match[stack.pop()[0]] = at
        elif token.kind == "op" and token.raw in (
            ";", "\n", "&&", "||", "|", "&",
        ):
            ops_by_depth.setdefault(depth, []).append(at)
    lo, hi = 0, len(tokens)
    while lo < hi and tokens[lo].raw in ("{", "("):
        closer = match.get(lo)
        if closer is None or closer >= hi:
            return False
        inner_lo, inner_hi = lo + 1, closer
        inner_words = []
        for at in range(inner_lo, inner_hi):
            token = tokens[at]
            if token.raw in ("{", "("):
                break
            if token.kind == "word":
                inner_words.append(token.word)
                if len(inner_words) >= 2:
                    break
            else:
                break
        probe = inner_words[1:] if inner_words[:1] == ["!"] else inner_words
        if probe and probe[0] in ("if", "while", "until", "for", "case", "select"):
            compound = _compound_masking(
                tokens[inner_lo:inner_hi], semicolon
            )
            if compound is not None:
                return compound
        boundaries = ops_by_depth.get(depths[lo] + 1, [])
        seg_lo = inner_lo
        at = bisect.bisect_left(boundaries, inner_hi) - 1
        while at >= 0 and boundaries[at] >= inner_lo:
            boundary = boundaries[at]
            if any(
                token.raw not in (";", "\n")
                for token in tokens[boundary + 1 : inner_hi]
            ):
                seg_lo = boundary + 1
                break
            inner_hi = boundary
            at -= 1
        lo, hi = seg_lo, inner_hi
        while lo < hi and tokens[lo].raw in (";", "\n"):
            lo += 1
    if lo >= hi:
        return False
    segment_tokens = tokens[lo:hi]
    head_words = [
        token.word for token in segment_tokens if token.kind == "word"
    ]
    negated = False
    for word in head_words:
        if word == "!":
            negated = not negated
            continue
        if word == "coproc":
            # A coproc runs asynchronously; its status is 0.
            # Alone it is a syntax error.
            rest = [
                token
                for token in segment_tokens
                if token.kind == "word" and token.word not in ("!", "coproc")
            ]
            redirects = [
                token for token in segment_tokens if token.kind == "redirect"
            ]
            return bool(rest or redirects) and not negated
        break
    if re.match(
        r"[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\)\s*(?:\{|\(|\[\[|if\b|while\b|until\b|for\b|case\b|select\b)",
        " ".join(token.raw for token in segment_tokens),
    ) or (
        head_words[:1] == ["function"]
        and len(head_words) > 2
        and head_words[2]
        in ("{", "(", "[[", "if", "while", "until", "for", "case", "select")
    ):
        # A function definition exits 0.
        return not negated
    compound_tokens = [
        token
        for token in segment_tokens
        if not (token.kind == "word" and token.word == "!")
    ]
    compound = _compound_masking(compound_tokens, semicolon)
    if compound is not None:
        return compound != negated
    operandless = _operandless_masking(segment_tokens)
    if operandless is not None:
        return operandless
    resolved = _resolve_command(segment_tokens, 0)
    if resolved is None:
        return False
    negated = resolved.negated
    # A lookup naming a masking word (`command -v -p
    # true`, `command -v curl true`, `type true`,
    # `which true`), or naming no word at all, exits 0
    # and masks the same way the word itself does; a
    # lookup that cannot succeed masks only negated. A
    # lookup naming only other words is outside the scan
    # either way, since whether they exist is not visible.
    if resolved.lookup_failed:
        return negated
    if resolved.lookup is not None:
        if resolved.lookup == "":
            return not negated
        if _lookup_masks(resolved.lookup, external_only=False):
            return not negated
        return False
    if resolved.word.rsplit("/", 1)[-1] in ("type", "which", "hash"):
        masks = _lookup_masking(
            resolved.word.rsplit("/", 1)[-1], resolved.args
        )
        return masks is not None and masks != negated
    if not resolved.word:
        return False
    word = resolved.word.rsplit("/", 1)[-1]
    rest = resolved.rest
    if word == "true":
        return not negated
    if word == "false":
        return negated
    if word == ":":
        return not negated
    if word in ("break", "continue"):
        return not negated
    if word in ("echo", "printf"):
        if word == "printf":
            args = [t.word for t in _argv_words(resolved.args)]
            if not args or args[0] in ("--help", "--version"):
                return False
            if re.search(r"%[^%a-zA-Z]*[zZ]", args[0]):
                return False
        # A diagnostic to stderr is not a fallback value; after
        # a semicolon an echo is logging, not masking.
        if semicolon or ">&2" in rest.split(";")[0]:
            return False
        return not negated
    if word in ("exit", "return"):
        # The status argument is the only argv word, with
        # redirects and a `--` before it not argv. It masks
        # when it evaluates to 0: any numeric spelling,
        # including a multiple of 256, within the signed
        # 64-bit range bash parses; an extra argument or
        # an out-of-range value fails instead.
        words = [token.word for token in _argv_words(resolved.args)]
        if words[:1] == ["--"]:
            words = words[1:]
        if len(words) != 1:
            return False
        match = re.fullmatch(r"\s*([+-]?)([0-9]+)\s*", words[0])
        if not match:
            return False
        digits = match.group(2).lstrip("0") or "0"
        if len(digits) > 19:
            return False
        value = int(digits)
        if match.group(1) == "-":
            value = -value
        return -(2**63) <= value < 2**63 and value % 256 == 0
    return False


def _segments(masked):
    """Segment (start, end) offsets split on command operators.

    `&&`/`||`/`;` inside `[[ ]]` or `(( ))` are part of the
    dispatch construct, not command separators, so they do
    not split.
    """
    segments = []
    start = 0
    bracket = 0
    paren = 0
    i = 0
    while i < len(masked):
        two = masked[i : i + 2]
        before = masked[i - 1] if i else " "
        after = masked[i + 2] if i + 2 < len(masked) else " "
        if two == "[[" and before in " \t\n;|&({!" and after in " \t\n\x01!-":
            bracket += 1
            i += 2
            continue
        if two == "]]" and bracket:
            bracket -= 1
            i += 2
            continue
        if two == "((" and before in " \t\n;|&({!$":
            paren += 1
            i += 2
            continue
        if two == "))" and paren:
            paren -= 1
            i += 2
            continue
        if bracket or paren:
            i += 1
            continue
        if two in ("&&", "||", ";;"):
            segments.append((start, i))
            i += 2
            start = i
            continue
        if masked[i] in ";\n" or (
            masked[i] == "|" and two != "||"
        ) or (masked[i] == "&" and two != "&&"):
            segments.append((start, i))
            i += 1
            start = i
            continue
        i += 1
    segments.append((start, len(masked)))
    return segments


def _arithmetic_hit(text, spans, span_hit):
    """True when a `$(( ))` expansion contains a status capture.

    Parenthesised subexpressions before the capture do not
    end the expansion; only the matching `))` does.
    """
    status_spans = sorted(span_hit)
    status_starts = [start for start, _end in status_spans]
    i = 0
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = _ansi_c_end(text, i)
            if end is None:
                return None
            i = end
            continue
        if c == "'":
            end = text.find("'", i + 1)
            i = len(text) if end == -1 else end + 1
            continue
        if c == "$" and text[i + 1 : i + 3] == "((":
            kind, end = _dollar_paren_kind(text, i)
            if kind == "arithmetic" and end is not None:
                at = bisect.bisect_right(status_starts, i)
                if at < len(status_spans) and status_spans[at][1] <= end:
                    return True
            i += 2
            continue
        i += 1
    return False


_LINE_HIT_CACHE = {}


def _ensure_recursion_budget():
    # Nesting depth in scanned text drives recursion in the
    # span scanners and the interior re-scan; raise the
    # limit so deep nesting classifies instead of crashing.
    # Past the budget, line_is_hit fails closed.
    if sys.getrecursionlimit() < 1000000:
        sys.setrecursionlimit(1000000)


def line_is_hit(text, _depth=0):
    head = text.lstrip(" \t")
    if re.match(r"(?:[{(!][ \t]*)?(?:coproc|!)[ \t](?!\()", head):
        if _STATUS_WORD_RE.search(text) or _status_command(text):
            return True
    _ensure_recursion_budget()
    key = (text, _depth)
    if key in _LINE_HIT_CACHE:
        return _LINE_HIT_CACHE[key]
    try:
        result = _chain_hit(text, _depth)
        if result is None:
            result = _line_is_hit(text, _depth)
    except RecursionError:
        result = True
    # Bounded: deep interiors slice per level, and caching
    # every slice retains quadratic memory.
    if len(text) <= 4096:
        if len(_LINE_HIT_CACHE) > 8192:
            _LINE_HIT_CACHE.clear()
        _LINE_HIT_CACHE[key] = result
    return result


def _chain_command_word(prefix):
    """First command word of a chain prefix, or None.

    Skips group openers, negation, keywords, time/command
    prefixes, redirects, assignments, and earlier segments;
    the word after the last segment operator is the command
    the capture belongs to.
    """
    segment = _SEGMENT_OP_RE.split(prefix)[-1]
    words = [
        token.word for token in _tokens(segment) if token.kind == "word"
    ]
    skip = {
        "if", "while", "until", "then", "do", "else", "elif",
        "time", "command", "builtin", "exec", "env", "coproc",
        "!", "{", "(", "-p",
    }
    at = 0
    while at < len(words):
        word = words[at]
        at += 1
        if word == "coproc":
            # Skip a coproc name before the command word.
            if (
                at + 1 < len(words)
                and words[at] not in _MASKING_WORDS
                and words[at] not in _DISPATCH_WORDS
                and words[at] not in _STATUS_COMMANDS
                and words[at] not in ("echo", "printf", "false")
            ):
                at += 1
            continue
        if word in skip or _ASSIGNMENT_RE.match(word):
            continue
        if re.fullmatch(r"\d*>&\d+|\d*>>?\S+|&>>?\S+|\d*<\S+", word):
            continue
        if word.startswith("-"):
            if word in {"--unset", "-u"}:
                at += 1
            continue
        return word.rsplit("/", 1)[-1]
    return None


def _chain_ops(part):
    """(operator, segment) pairs in a chain prefix/suffix part.

    A group segment keeps its inner operators. Pairs after
    a `;`/`;;`/`&` operator are outside the capture's
    AND-OR list and are dropped, except the operator that
    ends the list itself.
    """
    ops = list(_SEGMENT_OP_RE.finditer(part))
    pairs = []
    at = 0
    while at < len(ops):
        op = ops[at]
        seg_end = ops[at + 1].start() if at + 1 < len(ops) else len(part)
        segment = part[op.end() : seg_end]
        compound = re.match(
            r"[ \t]*!?\s*(?:if|while|until|for|case|select)\b", segment
        )
        if compound:
            terminator = re.search(
                r"\b(?:fi|done|esac)\b", part[op.end() :]
            )
            if terminator:
                seg_end = op.end() + terminator.end()
                segment = part[op.end() : seg_end]
                while at + 1 < len(ops) and ops[at + 1].start() < seg_end:
                    at += 1
        elif re.match(r"[ \t]*(?:\{[ \t;\n]|\()", segment):
            depth = 0
            scan = op.end()
            while scan < len(part):
                if part[scan] in "{(":
                    depth += 1
                elif part[scan] in "})":
                    depth -= 1
                    if depth == 0:
                        seg_end = scan + 1
                        break
                scan += 1
            segment = part[op.end() : seg_end]
            while at + 1 < len(ops) and ops[at + 1].start() < seg_end:
                at += 1
        if op.group(0) == ";" and at + 1 < len(ops) and ops[at + 1].group(0) == "&":
            segment = part[op.end() : ops[at + 1].end()]
        pairs.append((op.group(0), segment.strip(" \t\"")))
        at += 1
        if op.group(0) in (";", ";;", "&"):
            break
    return pairs


def _chain_hit(text, _depth):
    """Hit for a capture-chain line, or None when not one.

    One capture behind an inert prefix and suffix (bare,
    echo/printf, assignment, local/export, colon, group,
    subshell, negation, time, keywords, parameter opener,
    trailing words/redirects/operator segments): no dispatch
    head or status command outside the capture, so the line
    hits exactly when a logical line inside the capture
    does, the deepest capture masks its own status, or an
    operator segment outside the capture masks it. Descending
    iteratively over offsets, with mark/operator/dispatch/
    newline positions located once, keeps deep nesting linear.
    """
    start, stop = 0, len(text)
    while start < stop and text[start] in " \t":
        start += 1
    while stop > start and text[stop - 1] in " \t":
        stop -= 1
    descended = False
    last_span = None
    level_ops = []  # (operator, segment, inner_start, inner_stop)
    positions = None

    def any_in(marks, low, high):
        at = bisect.bisect_left(marks, low)
        return at < len(marks) and marks[at] < high

    while True:
        dollar = text.find("$(", start, stop)
        if dollar < 0:
            break
        prefix = text[start:dollar]
        if len(prefix) > 1024 or "((" in prefix or "[[" in prefix:
            break
        case_match = re.search(r"\bcase\b.*\bin\b[^)]*\)", prefix)
        prefix_tail = prefix[case_match.end() :] if case_match else prefix
        command = _chain_command_word(prefix_tail)
        if "((" in prefix or "[[" in prefix:
            break
        if command in _DISPATCH_WORDS or command in _STATUS_COMMANDS:
            break
        if (
            command in ("xargs", "env")
            and re.search(r"\b(?:test|let|expr|case)\b|\[\[?", prefix_tail)
        ) or re.search(
            r"-S\s+'[^']*\b(?:test|let|expr|case)\b", prefix_tail
        ):
            break
        if command and _INTERIOR_MARK_RE.fullmatch(command):
            break
        if any(
            shape in prefix
            for shape in ("<(", ">(", "!(", "?(", "*(", "+(", "@(")
        ):
            break
        # A mark before the final segment is another
        # command's status, not an inert argument. Case
        # pattern operators are not segment operators.
        prefix_ops = _chain_ops(prefix_tail)
        if prefix_ops:
            last_op_at = prefix.rfind(prefix_ops[-1][0])
            if _INTERIOR_MARK_RE.search(prefix[:last_op_at]):
                break
        kind, end = _dollar_paren_kind(text, dollar)
        if kind != "capture" or end is None or end > stop:
            break
        suffix = text[end:stop]
        if len(suffix) > 1024 or "$(" in suffix or "`" in suffix:
            break
        if '$"' in suffix or "$'" in suffix:
            break
        if any(
            shape in suffix
            for shape in ("<(", ">(", "!(", "?(", "*(", "+(", "@(")
        ):
            break
        suffix_ops = _chain_ops(suffix)
        if suffix_ops:
            first_op_at = suffix.find(suffix_ops[0][0])
            if _INTERIOR_MARK_RE.search(suffix[first_op_at:]):
                break
            for _op, segment in suffix_ops:
                word = _chain_command_word(segment)
                if word in _DISPATCH_WORDS or word in _STATUS_COMMANDS:
                    break
            else:
                word = None
            if word is not None:
                break
        # A double quote opened in the prefix closes in the
        # suffix; a balanced prefix takes no closing quote.
        if prefix.count('"') % 2:
            if '"' not in suffix:
                break
        elif suffix.lstrip(" \t").startswith('"'):
            break
        if not descended and _heredoc_scan(text)[2]:
            return None
        if positions is None:
            positions = tuple(
                [match.start() for match in regex.finditer(text)]
                for regex in (
                    _INTERIOR_MARK_RE,
                    _INTERIOR_OP_RE,
                    _DISPATCH_MARK_RE,
                    re.compile(r"\n"),
                    re.compile(r"\$\(|`"),
                )
            )
        marks, ops, dispatch, newlines, captures = positions
        inner_start, inner_stop = dollar + 2, end - 1
        bare = not prefix.strip(' \t"') and not suffix.strip(' \t"')
        bare_unquoted = bare and '"' not in prefix
        inner_newline = any_in(newlines, inner_start, inner_stop)
        if bare_unquoted and inner_newline and not any_in(
            marks, inner_start, inner_stop
        ):
            return False
        if (
            not bare_unquoted
            and not any_in(ops, inner_start, inner_stop)
            and not any_in(dispatch, inner_start, inner_stop)
            and not any_in(marks, inner_start, inner_stop)
            and not any_in(captures, inner_start, inner_stop)
        ):
            return _masked_inside_visible(text[dollar:end])
        # Operator segments outside the capture mask its
        # status when a status trigger is inside.
        if case_match and "|" not in case_match.group(0):
            level_ops.append(("case", "", inner_start, inner_stop))
        for op, segment in suffix_ops:
            level_ops.append((op, segment, inner_start, inner_stop))
        for op, _segment in prefix_ops:
            if op in ("||", "|"):
                final = _SEGMENT_OP_RE.split(prefix_tail)[-1].strip(" \t")
                level_ops.append(
                    (op, final + " x", inner_start, inner_stop)
                )
        last_span = (dollar, end)
        start, stop = inner_start, inner_stop
        descended = True
    if not descended:
        return None
    # The deepest capture may itself run curl/status with
    # its status masked inside, which no inner line shows.
    if _masked_inside_visible(text[last_span[0] : last_span[1]]):
        return True
    if any(
        line_is_hit(line, _depth + 1)
        for _, line in logical_lines(text[start:stop])
    ):
        return True
    marks = positions[0]
    trigger_bottom = _span_command(text[last_span[0] : last_span[1]])
    for op, segment, low, high in level_ops:
        if op == ";;" or op == "&&":
            continue
        if not (trigger_bottom and trigger_bottom[1]) and not _STATUS_WORD_RE.search(
            text[low:high]
        ):
            continue
        if op in ("|", "&", "case"):
            return True
        if _masking_rhs(segment, semicolon=op == ";"):
            return True
    return False


def _masked_inside_visible(span_text):
    """Masked-inside, counting only logical-line commands.

    A status command in a heredoc body does not run, so it
    does not count; one after the body does.
    """
    if span_text.startswith("$(") and span_text.endswith(")"):
        inner = span_text[2:-1]
    elif span_text.startswith("`") or span_text.startswith("\\`"):
        inner = _backquote_inner(span_text)
    else:
        inner = span_text
    if not any(
        _status_command(line) for _, line in logical_lines(inner)
    ):
        return False
    return _masked_inside(span_text)


def _nested_status_span(text, span):
    """(span, write_out) when a nested capture runs curl/status."""
    start, end = span
    if text.startswith("$(", start) or text.startswith("\\`", start):
        i = start + 2
    else:
        i = start + 1
    for _ in range(8):
        while i < end and text[i] in " \t\n({!":
            i += 1
        word_end = min(_word_end(text, i), end - 1)
        if word_end <= i:
            return None
        word = _decode_word(text[i:word_end].rstrip("\\"))
        base = word.rsplit("/", 1)[-1]
        if base in _STATUS_COMMANDS:
            found = _span_command(text[start:end])
            return (span, found[1]) if found else None
        if (
            word in _COMMAND_KEYWORDS
            or word in {"time", "command", "builtin", "exec", "env", "coproc"}
            or _ASSIGNMENT_RE.match(word)
        ):
            i = word_end
            continue
        return None
    return None


def _line_is_hit(text, _depth=0):
    head = text.lstrip(" \t")
    if re.match(r"(?:[{(!][ \t]*)?(?:coproc|!)[ \t](?!\()", head):
        # Async or negated: the line status is not curl's.
        if _STATUS_WORD_RE.search(text) or _status_command(text):
            return True
    extglob_spans = _heredoc_scan(text)[2]
    all_spans = _capture_spans(text)
    spans = [
        span
        for span in all_spans
        if not any(start <= span[0] and span[1] <= end for start, end in extglob_spans)
    ]
    extglob_captures = [span for span in all_spans if span not in spans]
    if spans and spans[0][0] == 0 and spans[0][1] == len(text):
        inner = (
            text[2:-1] if text.startswith("$(") else _backquote_inner(text)
        )
        return _masked_inside_visible(text) or (
            any(mark in inner for mark in _INTERIOR_MARKS)
            and any(
                line_is_hit(line, _depth + 1)
                for _, line in logical_lines(inner)
            )
        )
    # Spans arrive in start order, outer before inner, so
    # the outermost are a sweep, not a containment check.
    outermost = []
    outer_end = -1
    for start, end in spans:
        if start >= outer_end:
            outermost.append((start, end))
            outer_end = end
    span_hit = {}
    for start, end in outermost:
        span_text = text[start:end]
        found = _span_command(span_text)
        if found:
            span_hit[(start, end)] = found[1]  # write_out
            if _masked_inside(span_text):
                return True
    outermost_set = set(outermost)
    nested_status = [
        hit
        for span in spans + extglob_captures
        if span not in outermost_set
        for hit in [_nested_status_span(text, span)]
        if hit
    ]
    for span in extglob_captures:
        if _masked_inside_visible(text[span[0] : span[1]]):
            return True
    nested_starts = [span[0] for span, _write_out in nested_status]
    for start, end in outermost:
        span_text = text[start:end]
        if span_text.startswith("$(") and span_text.endswith(")"):
            inner = span_text[2:-1]
        elif span_text.startswith("`") or span_text.startswith("\\`"):
            inner = _backquote_inner(span_text)
        else:
            continue
        if (
            _INTERIOR_OP_RE.search(inner)
            or _DISPATCH_MARK_RE.search(inner)
            or _INTERIOR_MARK_RE.search(inner)
            or "$(" in inner
            or "`" in inner
        ) and any(
            line_is_hit(line, _depth + 1) for _, line in logical_lines(inner)
        ):
            return True
    # Masked line: outermost captures become a marker padded to
    # the same length, quotes blanked, offsets preserved.
    masked = list(_blank_operator_data(text))
    outer_end = -1
    for start, end in extglob_spans:
        if start < outer_end:
            continue
        outer_end = end
        for at in range(start, end):
            masked[at] = " "
    for start, end in outermost:
        for at in range(start, end):
            masked[at] = " "
        masked[start] = "\x01" if (start, end) in span_hit else "\x02"
    masked = "".join(masked)
    # Dispatch: a segment whose command is a dispatch construct
    # and which contains a status capture. Arithmetic
    # expansion around a capture counts wherever it sits.
    if _arithmetic_hit(
        text,
        spans,
        {**span_hit, **dict(nested_status)},
    ):
        return True
    for match in re.finditer(r"\$\[", text):
        close = text.find("]", match.end())
        if close != -1 and any(
            match.end() <= start < close
            for start, _end in list(span_hit) + [
                span for span, _w in nested_status
            ]
        ):
            return True
    span_at = 0
    for seg_start, seg_end in _segments(masked):
        while span_at < len(outermost) and outermost[span_at][1] <= seg_start:
            span_at += 1
        at = bisect.bisect_left(nested_starts, seg_start)
        nested_here = at < len(nested_starts) and nested_starts[at] < seg_end
        if "\x01" not in masked[seg_start:seg_end] and not nested_here:
            continue
        # The segment in original text, captures marked, so a
        # quoted dispatch head still decodes.
        segment = list(text[seg_start:seg_end])
        for start, end in outermost[span_at:]:
            if start >= seg_end:
                break
            if seg_start <= start and end <= seg_end:
                for at in range(start - seg_start, end - seg_start):
                    segment[at] = " "
                segment[start - seg_start] = (
                    "\x01" if (start, end) in span_hit else "\x02"
                )
        tokens = _tokens("".join(segment))
        # Every command position in the segment counts, not
        # only its head: a dispatch after a case pattern
        # (`404|200) test "$(curl ...)" = 404`) sits in the
        # segment the pattern's `|` split off, behind the
        # pattern label and its `)`.
        for position in _command_positions(tokens):
            resolved = _resolve_command(tokens, position)
            if resolved is None or not resolved.word:
                continue
            if resolved.raw == "(":  # `(( ))` arithmetic dispatch
                return True
            word = resolved.word.rsplit("/", 1)[-1]
            # `[`/`[[` may touch the capture directly.
            if word in _DISPATCH_WORDS or word.startswith("["):
                if "\x01" in masked[seg_start:seg_end] or nested_here:
                    return True
    # Masking outside the capture: a status word, a write-out
    # capture, or a write-out curl command on the line, whose
    # status a following `||`, `;`, newline, pipeline, or
    # background `&` replaces.
    line_command = _status_command(text)
    if (
        _STATUS_WORD_RE.search(text)
        or any(span_hit.values())
        or any(write_out for _span, write_out in nested_status)
        or (line_command and line_command[1])
    ):
        write_out_starts = sorted(
            [start for (start, _end), write_out in span_hit.items() if write_out]
            + [span[0] for span, write_out in nested_status if write_out]
        )
        compound_until = -1
        for op in re.finditer(
            r"\|\||&&|;|\n|(?<!\|)\|(?!\|)|(?<![<>&])&(?![&>])", masked
        ):
            if op.start() < compound_until:
                continue
            if op.group(0) in ("|", "&"):
                # A pipeline replaces the status with the next
                # command's, and a background `&` drops it,
                # when either is in the trigger's own command
                # segment. A pipeline needs a following
                # command; a background `&` does not.
                seg_start = max(
                    masked.rfind(sep, 0, op.start())
                    for sep in (";", "\n", "||", "&&")
                )
                segment = text[seg_start + 1 : op.start()]
                at = bisect.bisect_right(write_out_starts, seg_start)
                trigger_here = (
                    _STATUS_WORD_RE.search(segment)
                    or (
                        at < len(write_out_starts)
                        and write_out_starts[at] < op.start()
                    )
                    or (
                        (found := _status_command(segment)) is not None
                        and found[1]
                    )
                )
                if trigger_here and (
                    op.group(0) == "&" or masked[op.end() :].strip(" \t\n)")
                ):
                    return True
                continue
            if op.group(0) in (";", "\n") and re.search(
                r"\b(?:if|while|until|for|case|select)\b",
                masked[: op.start()],
            ) and re.search(
                r"\b(?:fi|done|esac)\b", masked[op.end() :]
            ):
                continue
            if op.group(0) in (";", "\n") and re.match(
                r"[ \t]*(?:do|then|done|fi|esac)\b", text[op.end() :]
            ):
                continue
            # The masking command is the next segment; a
            # group keeps its inner separators.
            rhs = text[op.end() :]
            compound_head = re.match(
                r"[ \t]*!?\s*\(?\s*(?:if|while|until|for|case|select)\b", rhs
            )
            if compound_head:
                terminator = re.search(
                    r"\b(?:fi|done|esac)\b", masked[op.end() :]
                )
                if terminator:
                    compound_until = op.end() + terminator.end()
            if not re.match(r"[ \t]*!?\s*[{(]", rhs) and not compound_head:
                bound = re.search(r"\|\||;|\n", masked[op.end() :])
                if bound is not None:
                    rhs = text[op.end() : op.end() + bound.start()]
            if _masking_rhs(rhs, semicolon=op.group(0) != "||"):
                return True
    return False


def scan_text(text):
    _ensure_recursion_budget()
    try:
        lines = list(logical_lines(text))
    except RecursionError:
        # Past the budget, scan physical lines so the deep
        # line is the one flagged and no finding is lost.
        return [
            (number, " ".join(line.split()))
            for number, line in enumerate(text.splitlines(), 1)
            if line_is_hit(line)
        ]
    return [
        (start, " ".join(line.split()))
        for start, line in lines
        if line_is_hit(line)
    ]


_HIT_CASES = [
    'code=$(curl -w "%{http_code}" https://x || true)',
    'code=$(curl -H "X: #y" -w "%{http_code}" https://x || true)',
    "code=$(curl -H 'X: #y' -w '%{http_code}' https://x || true)",
    'code="$(curl -H "X: #y" -w "%{http_code}" https://x || true)"',
    'code=`curl -H "X: #y" -w "%{http_code}" https://x || true`',
    'code="$(curl -H "X:\n#y" -w "%{http_code}" https://x || true)"',
    "code=$(curl -H 'X:\n#y' -w '%{http_code}' https://x || true)",
    'code=`curl -H "X: #y" -w "%{http_code}" https://x\n|| true`',
    '[ "`curl -w \\"%{http_code}\\" https://x`" = 404 ]',
    'case `curl -w "%{http_code}" https://x` in 404) echo y;; esac',
    '[[ `curl -w "%{http_code}" https://x` = 200 ]]',
    'test -n "$(curl -w "%{http_code}" https://x)"',
    '[ -n "`curl -w \\"%{http_code}\\" https://x`" ]',
    '(( $(curl -w "%{http_code}" https://x) == 404 ))',
    '(( `curl -w "%{http_code}" https://x` == 404 ))',
    'code=$(curl -w "%{http_code}" https://x || # mask\ntrue)',
    'code=`curl -w "%{http_code}" https://x || # mask\ntrue`',
    'code=$(curl -w "%{http_code}" https://x ||\n# mask\ntrue)',
    "curl -w \"%{http_code}\" -H $'X: \\' #y' https://x || true",
    "code=`curl -H $'X: \\' #y' -w \"%{http_code}\" https://x || true`",
    "code=$(curl -w \"%{http_code}\" https://x || 'true')",
    'code=$(curl -w "%{http_code}" https://x || "true")',
    'code=$(curl -w "%{http_code}" https://x || \\true)',
    'code=$(curl -w "%{http_code}" https://x || tr\\ue)',
    "code=$(curl -w \"%{http_code}\" https://x || $'true')",
    "code=$(curl -w \"%{http_code}\" https://x || ':')",
    # Negated, prefixed, and spaced dispatch.
    '[ ! "$(curl -w "%{http_code}" https://x)" = 404 ]',
    'test ! "$(curl -w "%{http_code}" https://x)" = 404',
    '[[ ! $(curl -w "%{http_code}" https://x) == 404 ]]',
    '(( ! $(curl -w "%{http_code}" https://x) == 404 ))',
    '[ "x$(curl -w "%{http_code}" https://x)" = x404 ]',
    'case "x$(curl -w "%{http_code}" https://x)" in x404) echo y;; esac',
    '[[ x$(curl -w "%{http_code}" https://x) == x404 ]]',
    '(( 0 + $(curl -w "%{http_code}" https://x) == 404 ))',
    '[ "$( curl -w "%{http_code}" https://x)" = 404 ]',
    'case "$( curl -w "%{http_code}" https://x)" in 404) echo y;; esac',
    'expr "$(curl -w "%{http_code}" https://x)" = 404',
    'x=$(( $(curl -w "%{http_code}" https://x) == 404 ))',
    '[ "$(status)" = 404 ]',
    # Masking behind prefixes and grouping, format in a
    # variable so no http_code literal appears.
    'code=$( curl -w "$fmt" https://x || true)',
    'code=$(command curl -w "$fmt" https://x || true)',
    'code=$(env curl -w "$fmt" https://x || true)',
    'code=$(env FOO=1 curl -w "$fmt" https://x || true)',
    'code=$(/usr/bin/curl -w "$fmt" https://x || true)',
    'code=$( (curl -w "$fmt" https://x || true) )',
    'code=$( { curl -w "$fmt" https://x || true; } )',
    'code=` curl -w "$fmt" https://x || true`',
    # Masking operators and spellings.
    'code=$(curl -w "$fmt" https://x; true)',
    'code=$(curl -w "$fmt" https://x; :)',
    'code=`curl -w "$fmt" https://x; true`',
    'code=$(curl -w "$fmt" https://x || echo 404)',
    'code=$(curl -w "$fmt" https://x || exit 0)',
    'code=$(curl -w "$fmt" https://x || { true; })',
    'code=$(curl -w "$fmt" https://x || (true))',
    'code=$(curl -w "$fmt" https://x || ! false)',
    "code=$(curl -w \"$fmt\" https://x || ''true)",
    "code=$(curl -w \"$fmt\" https://x || t''rue)",
    "code=$(curl -w \"$fmt\" https://x || $'tr\\x75e')",
    'code=$(curl -w "$fmt" https://x || /bin/true)',
    'code=$(curl -w "$fmt" https://x || command true)',
    'code=$(curl -w "$fmt" https://x | cat)',
    'code="`curl -w "%{http_code}" https://x || # mask\ntrue`"',
    'curl -w "%{http_code}" https://x || echo 404',
    'code=$(curl -w "%{http_code}" https://x || code=000 # mask\n)',
    # Operators inside [[ ]]/(( )) do not split the dispatch
    # segment; parenthesised arithmetic still dispatches.
    '[[ -n x && $(curl -w "%{http_code}" https://x) == 404 ]]',
    '[[ -n x || $(curl -w "%{http_code}" https://x) == 404 ]]',
    'if [[ -n x && $(curl -w "%{http_code}" https://x) == 404 ]]; then echo y; fi',
    '(( x > 0 && $(curl -w "%{http_code}" https://x) == 404 ))',
    '(( x > 0 || $(curl -w "%{http_code}" https://x) == 404 ))',
    'x=$(( (0) + $(curl -w "%{http_code}" https://x) ))',
    'x=$(( 1 + (2) + $(curl -w "%{http_code}" https://x) ))',
    # Dispatch heads decoded and resolved through prefixes.
    '/usr/bin/test "$(curl -w "%{http_code}" https://x)" = 404',
    'command test "$(curl -w "%{http_code}" https://x)" = 404',
    'command -p test "$(curl -w "%{http_code}" https://x)" = 404',
    'builtin test "$(curl -w "%{http_code}" https://x)" = 404',
    'exec test "$(curl -w "%{http_code}" https://x)" = 404',
    'env --unset FOO test "$(curl -w "%{http_code}" https://x)" = 404',
    '"test" "$(curl -w "%{http_code}" https://x)" = 404',
    "'test' \"$(curl -w \"%{http_code}\" https://x)\" = 404",
    '\\test "$(curl -w "%{http_code}" https://x)" = 404',
    "t''est \"$(curl -w \"%{http_code}\" https://x)\" = 404",
    'command [ "$(curl -w "%{http_code}" https://x)" = 404 ]',
    '(case $(curl -w "%{http_code}" https://x) in 404) echo y;; esac)',
    'FOO=1 test "$(curl -w "%{http_code}" https://x)" = 404',
    '2>/dev/null test "$(curl -w "%{http_code}" https://x)" = 404',
    'while x; do test "$(curl -w "%{http_code}" https://x)" = 404; done',
    # Curl command words decoded and resolved the same way.
    "code=$('curl' -w \"$fmt\" https://x || true)",
    'code=$("curl" -w "$fmt" https://x || true)',
    'code=$(\\curl -w "$fmt" https://x || true)',
    "code=$(c''url -w \"$fmt\" https://x || true)",
    "code=$($'curl' -w \"$fmt\" https://x || true)",
    'code=$(FOO=1 curl -w "$fmt" https://x || true)',
    'FOO=1 curl -w "$fmt" https://x || true',
    'code=$(command -p curl -w "$fmt" https://x || true)',
    'code=$(command -- curl -w "$fmt" https://x || true)',
    'code=$(env -i curl -w "$fmt" https://x || true)',
    'code=$(env -u FOO curl -w "$fmt" https://x || true)',
    'code=$(env -- curl -w "$fmt" https://x || true)',
    'code=$(exec curl -w "$fmt" https://x || true)',
    'code=$(2>/dev/null curl -w "$fmt" https://x || true)',
    'while x; do curl -w "$fmt" https://x || true; done',
    # Attached and combined-flag write-out spellings.
    'curl -w$fmt https://x | cat',
    'curl -sw "$fmt" https://x | cat',
    'curl -w$fmt https://x || true',
    'curl -sw "$fmt" https://x || true',
    'code=$(curl -w$fmt https://x) || true',
    'code=$(curl -sw "$fmt" https://x) || true',
    'code=$(curl -fsSw "$fmt" https://x || true)',
    'code=$(curl --write-out=$fmt https://x || true)',
    'code=$(curl -w"$fmt" https://x) || true',
    'code=$(curl -w "$fmt" https://x) | cat',
    # Masking commands behind prefixes and in a brace group
    # whose last command masks.
    'code=$(curl -w "$fmt" https://x) || command -p true',
    'code=$(curl -w "$fmt" https://x) || command -- true',
    'code=$(curl -w "$fmt" https://x) || env -i true',
    'code=$(curl -w "$fmt" https://x) || env -u FOO true',
    'code=$(curl -w "$fmt" https://x) || exec true',
    'code=$(curl -w "$fmt" https://x) || FOO=1 true',
    'code=$(curl -w "$fmt" https://x) || 2>/dev/null true',
    'code=$(curl -w "$fmt" https://x) || { echo failed >&2; echo 404; }',
    'code=$(curl -w "$fmt" https://x) || { echo 404; }',
    # An unquoted heredoc expansion runs.
    'cat <<EOF\n$(curl -w "$fmt" https://x || true)\nEOF',
    '(cat <<EOF\nbody\nEOF\ncode=$(curl -w "%{http_code}" https://y) || true\n)',
    'if ((a<<2)); then echo; fi\ncode=$(curl -w "%{http_code}" https://y) || true',
    'echo !(<<EOF)\ncode=$(curl -w "%{http_code}" https://y) || true',
    'for ((i=1<<2;i<9;i++)); do echo; done\ncode=$(curl -w "%{http_code}" https://y) || true',
    'echo !(<<EOF) !(<<EOF)\ncode=$(curl -w "%{http_code}" https://y) || true',
    'a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'echo !(cat<<EOF)\ncode=$(curl -w "%{http_code}" https://y) || true',
    'case $y in x|!(cat<<EOF)) echo;; esac\ncode=$(curl -w "%{http_code}" https://y) || true',
    '>x a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'x=!(a) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'case $y in a) echo;; esac; a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '>|x a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '>!(a) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '>!(a)!(b) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '>!(a)x!(b) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '> >(cat) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '> >(cat < <(cat)) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '2>x a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'coproc echo a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    '>?(a)-p a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'time -p -- a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'coproc NAME { a[1<<2]=x; }\ncode=$(curl -w "%{http_code}" https://y) || true',
    'f() { a[1<<2]=x; }; f\ncode=$(curl -w "%{http_code}" https://y) || true',
    'echo||time -p a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'echo|coproc echo a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'function f { a[1<<2]=x; }; f\ncode=$(curl -w "%{http_code}" https://y) || true',
    'echo $(case $y in a) a[1<<2]=x;; esac\ncode=$(curl -w "%{http_code}" https://y) || true\n)',
    '(case $y in a) echo;; esac; a[1<<2]=x)\ncode=$(curl -w "%{http_code}" https://y) || true',
    'cat <<EOF\n$(echo hi) $(a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x\n)\nEOF',
    'cat <<EOF\n$(echo hi\n) $(code=$(curl -w "%{http_code}" https://y) || true)\nEOF',
    'echo $(' * 30 + 'code=$(curl -w "%{http_code}" https://y); true' + ')' * 30,
    '$(( $(curl -w "%{http_code}" https://y) == 404 ))',
    'echo $(code=$(status -w "%{http_code}" https://y); true)',
    'x=(1) b[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'case $y in a) echo;; esac 2>x; a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'for ((i=$(echo 1; true)<<2;i<9;i++)); do echo; done\ncode=$(curl -w "%{http_code}" https://y) || true',
    "for ((i=aa[';']<<2;i<9;i++)); do echo; done\ncode=$(curl -w \"%{http_code}\" https://y) || true",
    # ANSI-C octal and \U escapes in command words.
    "code=$($'\\143url' -w \"$fmt\" https://x || true)",
    "code=$($'\\U00000063url' -w \"$fmt\" https://x || true)",
    "$'\\164est' \"$(curl -w \"%{http_code}\" https://x)\" = 404",
    "code=$(curl -w \"$fmt\" https://x) || $'\\164rue'",
    # env -S/--split-string: the split string is the argv.
    'code=$(env -S "curl -w $fmt https://x" || true)',
    "code=$(env -S'curl -w $fmt https://x' || true)",
    'code=$(env --split-string="curl -w $fmt https://x" || true)',
    'code=$(env --split-string "curl -w $fmt https://x" || true)',
    'code=$(env -iS "curl -w $fmt https://x" || true)',
    'env -S test "$(curl -w "%{http_code}" https://x)" = 404',
    "env -S 'test -n' \"$(curl -w \"%{http_code}\" https://x)\"",
    'code=$(curl -w "$fmt" https://x) || env -S true',
    "code=$(curl -w \"$fmt\" https://x) || env -S'true'",
    # A command lookup of a masking word exits 0 and masks.
    'code=$(curl -w "$fmt" https://x) || command -v true',
    'code=$(curl -w "$fmt" https://x) || command -V true',
    'code=$(curl -w "$fmt" https://x) || command -pv true',
    # Dispatch after a case pattern with alternation.
    'case 200 in 404|200) test "$(curl -w "%{http_code}" https://x)" = 404;; esac',
    # A backgrounded curl inside a capture loses its status
    # even with no following command.
    'code=$(curl -w "$fmt" https://x &)',
    # Lookup masking and backgrounding outside the capture.
    'code=$(curl -w "$fmt" https://x) || type true',
    'code=$(curl -w "$fmt" https://x) || which true',
    'code=$(curl -w "$fmt" https://x) &',
    'curl -w "%{http_code}" https://x &',
    # A real operator after an arithmetic expansion still
    # backgrounds, pipelines, or masks.
    'curl -w "%{http_code}" https://x/$((port & 0xff)) &',
    'code=$(curl -w "%{http_code}" https://x/$((port & 0xff)) &)',
    "`status || true`",
    "`curl https://x || true`",
    "`status; true`",
    "`status &`",
    "`status\ntrue`",
    "$(status\ntrue)",
    "$(curl https://x\ntrue)",
    "$(status || true\n)",
    "$(echo hi\nstatus; true)",
    'echo $(te""st "$(curl -w "%{http_code}" https://x)" = 404)',
    '"$(te""st "$(curl -w "%{http_code}" https://x)" = 404)"',
    "echo $(( $(echo $(status)) ))",
    "(( $(echo $(status)) == 404 ))",
    '[ "$(echo $(status))" = 404 ]',
    "[[ $(echo $(status)) = 404 ]]",
    'curl -w "%{http_code}" https://x || echo hi >&2 &',
    'curl -w "%{http_code}" https://x || echo hi >&2 | cat',
    'curl -w "%{http_code}" https://x && echo hi &',
    'curl -w "%{http_code}" https://x && echo hi >&2 | cat',
    "echo $(" * 1000
    + 'curl -w "%{http_code}" https://x || true'
    + ") foo" * 1000,
    "echo status $(" * 1000
    + 'curl -w "%{http_code}" https://x || true'
    + ")" * 1000,
    "echo $(" * 1000
    + 'curl -w "%{http_code}" https://x || true'
    + ") 2>&1" * 1000,
    "(echo $(" * 8000
    + 'curl -w "%{http_code}" https://x || true'
    + "))" * 8000,
    "echo `echo \\`status || true\\``",
    '[ "`echo \\`status\\``" = 404 ]',
    "echo `test \\`status\\` = 404`",
    'curl -w "%{http_code}" https://x || \\\ntrue',
    'code=$(curl -w "%{http_code}" https://x) || \\\ntrue',
    'curl -w "%{http_code}" https://x; \\\ntrue',
    "echo @(a|$(status || true))",
    "echo ?(a|$(status || true))",
    "echo @(a|`status || true`)",
    "[[ x == @(a|$(status)) ]]",
    "case x in @(a|$(status))) echo;; esac",
    'code=$(curl -w "%{http_code}" https://x) || coproc true',
    'coproc test "$(curl -w "%{http_code}" https://x)" = 404',
    'code=$(curl -w "%{http_code}" https://x) || coproc NAME true',
    'coproc NAME test "$(curl -w "%{http_code}" https://x)" = 404',
    'curl -w "%{http_code}" https://x || if true; then false || true; fi',
    'curl -w "%{http_code}" https://x || case $x in *) false || true;; esac',
    'curl -w "%{http_code}" https://x || for i in x; do true; done',
    'curl -w "%{http_code}" https://x || f() (false)',
    'curl -w "%{http_code}" https://x || f() ((0))',
    'curl -w "%{http_code}" https://x || case $v in *) true;; x) false;; esac',
    'curl -w "%{http_code}" https://x || env --block-signal=CLD true',
    'curl -w "%{http_code}" https://x || /usr/bin/time --help',
    'curl -w "%{http_code}" https://x || case $v in x) false;;& *) true;; esac',
    'curl -w "%{http_code}" https://x || while cmd; do break; done',
    'curl -w "%{http_code}" https://x || (case x in x) true;; esac)',
    'xargs test "$(curl -w "%{http_code}" https://x)" = 404',
    'curl -w "%{http_code}" https://x || xargs -n +1 echo',
    'curl -w "%{http_code}" https://x || (if false; then false; fi)',
    'curl -w "%{http_code}" https://x || case a in b) false;; *) true;; esac',
    'curl -w "%{http_code}" https://x || for i in a; do if true; then true; fi; done',
    'curl -w "%{http_code}" https://x || select x in a; do true; break; done <<<1',
    'curl -w "%{http_code}" https://x || break',
    'curl -w "%{http_code}" https://x || case x in x) case x in x) true;; esac;; esac',
    'curl -w "%{http_code}" https://x || exec -afoo true',
    'curl -w "%{http_code}" https://x || { false; } | true',
    'curl -w "%{http_code}" https://x || if ((1)); then true; else false; fi',
    'curl -w "%{http_code}" https://x || case $v in x|y) true;; *) true;; esac',
    'curl -w "%{http_code}" https://x || false &',
    'coproc curl -w "%{http_code}" https://x',
    '! code=$(curl -w "%{http_code}" https://x)',
    'curl -w "%{http_code}" https://x || while $c; do false || true; done',
    'curl -w "%{http_code}" https://x || if true; then { true; }; fi',
    'curl -w "%{http_code}" https://x || case $x in *) { true; };; esac',
    'curl -w "%{http_code}" https://x || if $c; then true; elif $d; then true; else true; fi',
    'curl -w "%{http_code}" https://x || ! case $x in *) false;; esac',
    'curl -w "%{http_code}" https://x || f() { false; }',
    'curl -w "%{http_code}" https://x || xargs -P0',
    'curl -w "%{http_code}" https://x || xargs --max-procs=0',
    'curl -w "%{http_code}" https://x || xargs -P0 echo',
    'curl -w "%{http_code}" https://x || env --block-signal=INT,TERM true',
    'curl -w "%{http_code}" https://x || env --block-signal=RTMIN+1 true',
    'curl -w "%{http_code}" https://x || env --block-signal=INT, true',
    'curl -w "%{http_code}" https://x || env --block-signal= true',
    'curl -w "%{http_code}" https://x || builtin command true',
    'curl -w "%{http_code}" https://x || builtin builtin true',
    'curl -w "%{http_code}" https://x || builtin exec true',
    'curl -w "%{http_code}" https://x || /usr/bin/time -o /tmp/out true',
    'curl -w "%{http_code}" https://x || /usr/bin/time --output /tmp/out true',
    'curl -w "%{http_code}" https://x || /usr/bin/time -f %e true',
    'code=$(coproc curl -w "$fmt" https://x)',
    'code=$(! curl -w "$fmt" https://x)',
    "curl -w \"%{http_code}\" https://x || env " * 1 + "env " * 4000 + "true",
    'curl -w "%{http_code}" https://x || /usr/bin/env true',
    'curl -w "%{http_code}" https://x || ./env true',
    'curl -w "%{http_code}" https://x || /usr/bin/env echo hi',
    'curl -w "%{http_code}" https://x || /usr/bin/time true',
    'curl -w "%{http_code}" https://x || /usr/bin/xargs echo',
    'curl -w "%{http_code}" https://x || /usr/bin/env -i true',
    'curl -w "%{http_code}" https://x || case $x in x) true;; esac',
    'curl -w "%{http_code}" https://x || case $x in x) true;; y) true;; esac',
    'curl -w "%{http_code}" https://x || case $x in *) ;; esac',
    'curl -w "%{http_code}" https://x || case x in x) ;; esac',
    'curl -w "%{http_code}" https://x || env --list-signal-handling',
    'curl -w "%{http_code}" https://x || env -a name true',
    'curl -w "%{http_code}" https://x || env --argv0=name true',
    'curl -w "%{http_code}" https://x || env -iS true',
    'curl -w "%{http_code}" https://x || env -vS true',
    'curl -w "%{http_code}" https://x || env --ignore-env true',
    'curl -w "%{http_code}" https://x || env --uns=FOO true',
    'curl -w "%{http_code}" https://x || env --split=true',
    'curl -w "%{http_code}" https://x || env --nul',
    'curl -w "%{http_code}" https://x || env --deb',
    'curl -w "%{http_code}" https://x || env --block true',
    'curl -w "%{http_code}" https://x || env --chd=/tmp true',
    'curl -w "%{http_code}" https://x || xargs -rn1',
    'curl -w "%{http_code}" https://x || xargs -0n1',
    'curl -w "%{http_code}" https://x || xargs -trn1',
    'curl -w "%{http_code}" https://x || xargs -l',
    'curl -w "%{http_code}" https://x || xargs -i',
    'curl -w "%{http_code}" https://x || xargs --replace',
    'curl -w "%{http_code}" https://x || xargs -e',
    'curl -w "%{http_code}" https://x || xargs --eof=EOF',
    'curl -w "%{http_code}" https://x || xargs --help',
    'curl -w "%{http_code}" https://x || xargs --version',
    'curl -w "%{http_code}" https://x || xargs --show-limits',
    'curl -w "%{http_code}" https://x || xargs --process-slot-var=X',
    'curl -w "%{http_code}" https://x || xargs --no-run',
    'curl -w "%{http_code}" https://x || xargs --max-a=1',
    '[ "$(/usr/bin/env curl -w "%{http_code}" https://x)" = 404 ]',
    '[ "$(/usr/bin/time curl -w "%{http_code}" https://x)" = 404 ]',
    'x=$(curl -s -w "%{http_code}" http://x) || /usr/bin/env',
    'x=$(curl -s -w "%{http_code}" http://x) || /bin/env -i',
    'x=$(curl -s -w "%{http_code}" http://x) || env -uFOO',
    'x=$(curl -s -w "%{http_code}" http://x) || env --unset=FOO',
    'x=$(curl -s -w "%{http_code}" http://x) || env -',
    'x=$(curl -s -w "%{http_code}" http://x) || env -iu FOO',
    'x=$(curl -s -w "%{http_code}" http://x) || env --block-signal',
    'x=$(curl -s -w "%{http_code}" http://x) || env --ignore-signal=PIPE',
    'x=$(curl -s -w "%{http_code}" http://x) || env --help',
    'x=$(curl -s -w "%{http_code}" http://x) || env -S \'\'',
    'x=$(curl -s -w "%{http_code}" http://x) || env -S FOO=1',
    'x=$(curl -s -w "%{http_code}" http://x) || env -S -i',
    'x=$(curl -s -w "%{http_code}" http://x) || env --split-string=',
    'x=$(curl -s -w "%{http_code}" http://x) || env -S env',
    'x=$(curl -s -w "%{http_code}" http://x) || exec -ca name',
    'x=$(curl -s -w "%{http_code}" http://x) || exec -ac',
    'x=$(curl -s -w "%{http_code}" http://x) || {fd}>/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || exec {fd}>/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || command env',
    'x=$(curl -s -w "%{http_code}" http://x) || exec env',
    'x=$(curl -s -w "%{http_code}" http://x) || time env',
    'x=$(curl -s -w "%{http_code}" http://x) || command command',
    'x=$(curl -s -w "%{http_code}" http://x) || time command',
    'x=$(curl -s -w "%{http_code}" http://x) || command builtin',
    'x=$(curl -s -w "%{http_code}" http://x) || time exec',
    'x=$(curl -s -w "%{http_code}" http://x) || env env',
    'x=$(curl -s -w "%{http_code}" http://x) || time time',
    'x=$(curl -s -w "%{http_code}" http://x) || xargs',
    'x=$(curl -s -w "%{http_code}" http://x) || xargs -0',
    'x=$(curl -s -w "%{http_code}" http://x) || /usr/bin/xargs',
    'x=$(curl -s -w "%{http_code}" http://x) || coproc >/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || coproc env',
    'x=$(curl -s -w "%{http_code}" http://x) || coproc false',
    'x=$(curl -s -w "%{http_code}" http://x) || coproc { false; }',
    'x=$(curl -s -w "%{http_code}" http://x) || if false; then false; fi',
    'x=$(curl -s -w "%{http_code}" http://x) || while false; do false; done',
    'x=$(curl -s -w "%{http_code}" http://x) || for i in; do false; done',
    'x=$(curl -s -w "%{http_code}" http://x) || case x in y) false;; esac',
    'x=$(curl -s -w "%{http_code}" http://x) || case x in x) env;; esac',
    'x=$(curl -s -w "%{http_code}" http://x) || >/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || 2>/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || env',
    'x=$(curl -s -w "%{http_code}" http://x) || env -i',
    'x=$(curl -s -w "%{http_code}" http://x) || env FOO=1',
    'x=$(curl -s -w "%{http_code}" http://x) || env -u FOO',
    'x=$(curl -s -w "%{http_code}" http://x) || command',
    'x=$(curl -s -w "%{http_code}" http://x) || command -p',
    'x=$(curl -s -w "%{http_code}" http://x) || builtin',
    'x=$(curl -s -w "%{http_code}" http://x) || exec',
    'x=$(curl -s -w "%{http_code}" http://x) || exec >/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || time',
    'x=$(curl -s -w "%{http_code}" http://x) ; >/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) ; env',
    'x=$(curl -s -w "%{http_code}" http://x) || { false; >/dev/null; }',
    'x=$(curl -s -w "%{http_code}" http://x) || { false; env; }',
    'code=$(curl -w "%{http_code}" https://x) || '
    + "{ " * 1600
    + "true "
    + ";} " * 1600,
    'curl -w "%{http_code}" https://x/$((port | 1)) | cat',
    'code=$(curl -w "%{http_code}" https://x/$((port & 1)) || true)',
    'code=$(case $y in a) curl -w "%{http_code}" https://x || true;; esac)',
    'curl -w "%{http_code}" https://x < <(echo hi) &',
    'curl -w "%{http_code}" https://x/$(case $y in a|esac) echo hi;; esac) &',
    'code=$(case $y in a) curl -w "%{http_code}" https://x | cat; esac >file)',
    # An unspaced subshell in a capture masks the same way
    # as a spaced one; command words in an arithmetic
    # closer shape are a capture, not variables.
    'code=$((curl -w "%{http_code}" https://x) | cat)',
    'code=$((curl -w "%{http_code}" https://x) || true)',
    'code=$((curl -w "%{http_code}" https://x); true)',
    'code=$((curl -w "%{http_code}" https://x) &)',
    'code=$(( curl -w "%{http_code}" https://x ) | cat)',
    'code=$(((curl -w "%{http_code}" https://x)) | cat)',
    'code=$((curl -w "%{http_code}" https://x | cat))',
    'code="$((curl -w "%{http_code}" https://x) | cat)"',
    'code=$((curl -w "%{http_code}" https://x) |& cat)',
    'code=$((curl -w "%{http_code}" https://x) && true)',
    'code=$((echo hi; curl -w "%{http_code}" https://x) | cat)',
    'code=$((echo hi; curl -w "%{http_code}" https://x | cat))',
    'code=$((status) || true)',
    'code=$((status foo || true))',
    '[ "$((curl -w "%{http_code}" https://x))" = 404 ]',
    'test "$((curl -w "%{http_code}" https://x) )" = 404',
    'code=$(curl -w "%{http_code}" https://x/$((curl -w "%{http_code}" https://y) | cat))',
    'curl -w "%{http_code}" https://x/$((curl -w "%{http_code}" https://y) | cat)',
    'curl -w "%{http_code}" https://x/$((curl & aa[\'key\'])) &',
    'curl -w "%{http_code}" https://x/${aa[a}b]} &',
    'code=$(curl -w "%{http_code}" https://x/$(echo ${aa[a{b]} &) | cat)',
    "curl -w \"%{http_code}\" https://x/${aa[a{b]} # don't\ncode=$(curl -w \"%{http_code}\" https://y) || true",
    'curl -w "%{http_code}" https://x/${aa[a} #b]} | cat',
    'curl -w "%{http_code}" https://x/${aa[<<]}\ncode=$(curl -w "%{http_code}" https://y) || true',
    'curl -w "%{http_code}" https://x <<<word\ncode=$(curl -w "%{http_code}" https://y) || true',
    'curl -w "%{http_code}" https://x/`echo hi #x` &',
    'curl -w "%{http_code}" https://x/${p:-`echo #`} | cat',
    'code=$(curl -w "%{http_code}" https://x/`echo #` || true)',
    "curl -w \"%{http_code}\" https://x/`echo 'x' #c` &",
    "curl -w \"%{http_code}\" https://x/`echo $'x' #c` &",
    'curl -w "%{http_code}" https://x "a \\" <<EOF"\ncode=$(curl -w "%{http_code}" https://y) || true',
    'x=$((a[$(curl -w "%{http_code}" https://x)]))',
    'code=$(curl -w "%{http_code}" https://x; >file)',
    # Locale-quote command words decode like double quotes,
    # for the capture command, dispatch head, masking
    # command, lookup word, and prefix alike.
    'code=$($"curl" -w "$fmt" https://x || true)',
    'code=$($"status" || true)',
    '$"test" "$(curl -w "%{http_code}" https://x)" = 404',
    '$"[" "$(curl -w "%{http_code}" https://x)" = 404 ]',
    'code=$(curl -w "$fmt" https://x) || $"true"',
    'code=$(curl -w "$fmt" https://x) || $"echo" 404',
    'code=$(curl -w "$fmt" https://x) || $"printf" 404',
    'code=$(curl -w "$fmt" https://x) || command -v $"true"',
    'code=$($"command" curl -w "$fmt" https://x || true)',
    'code=$(env -S $"curl -w $fmt https://x" || true)',
    'code=$(curl -w "$fmt" https://x) || env -S $"true"',
    'code=$(curl -w "$fmt" https://x) || $"t"rue',
    'code=$(curl -w "$fmt" https://x) || exit $"0"',
    'code=$(curl $"-w" "$fmt" https://x) || true',
    'code=$(curl -w "$fmt" https://x) || $"/bin/true"',
    # Lookup flags before the named word, and a masking
    # word among several lookup operands, still mask.
    'code=$(curl -w "$fmt" https://x) || command -v -p true',
    'code=$(curl -w "$fmt" https://x) || command -V -p true',
    'code=$(curl -w "$fmt" https://x) || command -v -vp true',
    'code=$(curl -w "$fmt" https://x) || command -v -p -- true',
    'code=$(curl -w "$fmt" https://x) || command -v curl true',
    'code=$(curl -w "$fmt" https://x) || command -v -- -p true',
    'code=$(curl -w "$fmt" https://x) || type curl true',
    'code=$(curl -w "$fmt" https://x) || which curl true',
    'code=$(curl -w "$fmt" https://x) || hash curl true',
    'code=$(curl -w "$fmt" https://x) || $"command" -v -p $"true"',
    # A redirect before the named word, the lookup flag, or
    # a prefix flag is not argv: the lookup still masks.
    'code=$(curl -w "$fmt" https://x) || command -v >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || command -v -p >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || command -v > /dev/null true',
    'code=$(curl -w "$fmt" https://x) || command -v curl >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || command >/dev/null -v true',
    'code=$(curl -w "$fmt" https://x) || command >/dev/null -p true',
    'code=$(curl -w "$fmt" https://x) || type >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || type curl >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || which >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || hash >/dev/null true',
    'code=$(curl -w "$fmt" https://x) || env >/dev/null -i true',
    'code=$(curl -w "$fmt" https://x) || exit >/dev/null 0',
    # A lookup naming no word exits 0 and masks, except
    # `which`, which fails with no operand.
    'code=$(curl -w "$fmt" https://x) || command -v',
    'code=$(curl -w "$fmt" https://x) || command -v >/dev/null',
    'code=$(curl -w "$fmt" https://x) || type',
    'code=$(curl -w "$fmt" https://x) || hash',
    # Valid lookup flags and the words each lookup finds:
    # `type -f`/`-p`/`-t` and `hash` find builtins, a
    # PATH-only lookup finds the external masking words.
    'code=$(curl -w "$fmt" https://x) || type -f exit',
    'code=$(curl -w "$fmt" https://x) || type -p exit',
    'code=$(curl -w "$fmt" https://x) || type -t exit',
    'code=$(curl -w "$fmt" https://x) || type -P true',
    'code=$(curl -w "$fmt" https://x) || hash exit',
    'code=$(curl -w "$fmt" https://x) || hash -p /bin/true true',
    'code=$(curl -w "$fmt" https://x) || which echo',
    'code=$(curl -w "$fmt" https://x) || which printf',
    # A negated lookup that cannot succeed masks.
    'code=$(curl -w "$fmt" https://x) || ! type -x true',
    'code=$(curl -w "$fmt" https://x) || ! hash -d true',
    'code=$(curl -w "$fmt" https://x) || ! which exit',
    'code=$(curl -w "$fmt" https://x) || ! command -v -x true',
    # A builtin-only operand makes a PATH-only lookup fail
    # however many other words it names, so the negated
    # lookup masks.
    'code=$(curl -w "$fmt" https://x) || ! which exit true',
    'code=$(curl -w "$fmt" https://x) || ! type -P exit true',
    'code=$(curl -w "$fmt" https://x) || ! which return printf',
    'code=$(curl -w "$fmt" https://x) || ! which exit curl',
    # An exit/return status argument that evaluates to 0
    # masks in any numeric spelling.
    'code=$(curl -w "$fmt" https://x) || exit 00',
    'code=$(curl -w "$fmt" https://x) || return 00',
    'code=$(curl -w "$fmt" https://x) || exit +0',
    'code=$(curl -w "$fmt" https://x) || exit -0',
    "code=$(curl -w \"$fmt\" https://x) || exit ' 0'",
    'code=$(curl -w "$fmt" https://x) || exit 256',
    'code=$(curl -w "$fmt" https://x) || return 256',
    'code=$(curl -w "$fmt" https://x) || exit -- 00',
    'code=$(curl -w "$fmt" https://x) || exit >/dev/null 00',
    # A `hash -p` assignment with a name succeeds whatever
    # the name is; with no name, or in `-t` print mode, it
    # fails, so those mask only negated.
    'code=$(curl -w "$fmt" https://x) || hash -p /bin/true curl',
    'code=$(curl -w "$fmt" https://x) || hash -p/bin/true curl',
    'code=$(curl -w "$fmt" https://x) || hash -dp /bin/true curl',
    'code=$(curl -w "$fmt" https://x) || hash -pt curl',
    'code=$(curl -w "$fmt" https://x) || ! hash -p /bin/true',
    'code=$(curl -w "$fmt" https://x) || ! hash -t -p /bin/true curl',
    'code=$(curl -w "$fmt" https://x) || ! hash -p /bin/true -t curl',
    'code=$(curl -w "$fmt" https://x) || ! hash -p /bin/true -x curl',
    # A dash-spelled, empty, or directory lookup operand
    # cannot be found, so the negated lookup masks. The
    # dash spelling counts after the first operand or
    # after `--` (`which` still parses options after an
    # operand), and a bare `-` or empty word counts
    # anywhere; `hash` records a slash name, so only
    # `..` is a directory operand there.
    'code=$(curl -w "$fmt" https://x) || ! type true -x',
    'code=$(curl -w "$fmt" https://x) || ! hash true -x',
    'code=$(curl -w "$fmt" https://x) || ! type -- -x',
    'code=$(curl -w "$fmt" https://x) || ! hash -- -x',
    'code=$(curl -w "$fmt" https://x) || ! which -- -x',
    'code=$(curl -w "$fmt" https://x) || ! command -v -- -x',
    'code=$(curl -w "$fmt" https://x) || ! type -',
    'code=$(curl -w "$fmt" https://x) || ! hash -',
    'code=$(curl -w "$fmt" https://x) || ! which -',
    'code=$(curl -w "$fmt" https://x) || ! command -v -',
    "code=$(curl -w \"$fmt\" https://x) || ! type ''",
    "code=$(curl -w \"$fmt\" https://x) || ! hash ''",
    "code=$(curl -w \"$fmt\" https://x) || ! which ''",
    "code=$(curl -w \"$fmt\" https://x) || ! command -v ''",
    "code=$(curl -w \"$fmt\" https://x) || ! type true ''",
    "code=$(curl -w \"$fmt\" https://x) || ! which true ''",
    'code=$(curl -w "$fmt" https://x) || ! type true --',
    'code=$(curl -w "$fmt" https://x) || ! hash true --',
    'code=$(curl -w "$fmt" https://x) || ! which -- true --',
    'code=$(curl -w "$fmt" https://x) || ! which true -',
    'code=$(curl -w "$fmt" https://x) || ! type /',
    'code=$(curl -w "$fmt" https://x) || ! which true/',
    'code=$(curl -w "$fmt" https://x) || ! type true ..',
    'code=$(curl -w "$fmt" https://x) || ! which ..',
    'code=$(curl -w "$fmt" https://x) || ! hash ..',
    'code=$(curl -w "$fmt" https://x) || ! command -v /',
    'code=$(curl -w "$fmt" https://x) || ! command -v ..',
    "code=$(curl -w \"$fmt\" https://x) || ! command -v '' -x",
    'code=$(curl -w "$fmt" https://x) || ! which true -- -x',
    # Controls: `which` options after an operand, a
    # `hash -p` assignment name, and a `command -v`
    # masking operand beside an impossible one still
    # succeed, as does a `hash` slash name.
    'code=$(curl -w "$fmt" https://x) || which true -x',
    'code=$(curl -w "$fmt" https://x) || which true -a',
    'code=$(curl -w "$fmt" https://x) || which true --',
    'code=$(curl -w "$fmt" https://x) || hash -p /bin/true -- -x',
    "code=$(curl -w \"$fmt\" https://x) || hash -p /bin/true ''",
    'code=$(curl -w "$fmt" https://x) || hash -p /bin/true ..',
    'code=$(curl -w "$fmt" https://x) || command -v true -x',
    'code=$(curl -w "$fmt" https://x) || command -v -- -x true',
    'code=$(curl -w "$fmt" https://x) || hash true /',
    'echo $(echo response_code; true)',
    'x=$(echo response_code; true)',
    'echo "$(echo response_code; true)"',
    'echo `echo response_code; true`',
    'code=$(!time curl -w "%{http_code}" https://x || true)',
    'code=$(time x=1 curl -w "%{http_code}" https://x || true)',
    'code=$(coproc x=1 curl -w "%{http_code}" https://x || true)',
    "$(" * 60 + 'curl -w "%{http_code}" https://x || true' + ")" * 60,
    "echo " + "$(" * 60 + 'curl -w "%{http_code}" https://x || true' + ")" * 60,
    "echo " + "$(" * 1000 + 'curl -w "%{http_code}" https://x || true' + ")" * 1000,
    'coproc echo 2<<EOF\nx\nEOF\ncode=$(curl -w "%{http_code}" https://y) || true',
    'case $y in a)time curl -w "%{http_code}" https://x || true;; esac',
    'coproc echo &>x\ncode=$(curl -w "%{http_code}" https://y) || true',
    'case $y in a) x=1 echo;; esac\ncode=$(curl -w "%{http_code}" https://y) || true',
    'for ((i=0;i<1;i++)) do curl -w "%{http_code}" https://x || true; done',
    'echo|&coproc curl -w "%{http_code}" https://x || true',
    'coproc -x curl -w "%{http_code}" https://x || true',
    '> >(cat) time curl -w "%{http_code}" https://x || true',
    'echo ' + '$(' * 500 + '\ncode=$(curl -w "%{http_code}" https://y); true\n' + ')' * 500,
    'echo ' + '$(' * 2000 + '\ncode=$(curl -w "%{http_code}" https://y); true\n' + ')' * 2000,
    'echo ' + '$(' * 4000 + 'curl -w "%{http_code}" https://x || true' + ')' * 4000,
    'echo hi\ncode=$(curl -w "%{http_code}" https://y) || true\n'
    + "echo " + "$(( " * 34000 + "1" + " ))" * 34000,
    'echo $(( $(status) ))',
    'echo $(( $(curl https://x) ))',
    '"$(status || true)"',
    '"$(curl https://x || true)"',
    '$(status || true)',
    'x=$([ "$(curl -w "%{http_code}" https://x)" = 404 ])',
    'echo $(test "$(curl -w "%{http_code}" https://x)" = 404)',
    "echo $(echo $(cu''rl -w \"%{http_''code}\" https://x || true))",
    'printf %s $(' * 2000 + 'curl -w "%{http_code}" https://x || true' + ')' * 2000,
    'echo -n $(' * 1000 + 'curl -w "%{http_code}" https://x || true' + ')' * 1000,
    "$(" * 55 + 'curl -w "%{http_code}" https://x || true' + ")" * 55
    + "\n"
    + "$(" * 15 + 'curl -w "%{http_code}" https://x || true' + ")" * 15,
    "$(" * 15 + 'curl -w "%{http_code}" https://x || true' + ")" * 15
    + "\n"
    + "$(" * 55 + 'curl -w "%{http_code}" https://x || true' + ")" * 55,
]

_MISS_CASES = [
    'curl -w "%{http_code}" https://x || if true; then true && false; fi',
    'curl -w "%{http_code}" https://x || case $x in *) true && false;; esac',
    'curl -w "%{http_code}" https://x || case x in x) true;& y) false;; esac',
    'curl -w "%{http_code}" https://x || env -0 true',
    'curl -w "%{http_code}" https://x || env --unset= true',
    'curl -w "%{http_code}" https://x || xargs -d \'\' echo',
    'curl -w "%{http_code}" https://x || xargs -d ab echo',
    'curl -w "%{http_code}" https://x || exec -x true',
    'curl -w "%{http_code}" https://x || time -p -p true',
    'curl -w "%{http_code}" https://x || ! !',
    "echo a; echo b" * 16000,
    'curl -w "%{http_code}" https://x || /usr/bin/command',
    'curl -w "%{http_code}" https://x || /bin/builtin',
    'curl -w "%{http_code}" https://x || /usr/bin/exec',
    'curl -w "%{http_code}" https://x || /usr/bin/time',
    'curl -w "%{http_code}" https://x || if false; then true; else false; fi',
    'curl -w "%{http_code}" https://x || if true; then false; else true; fi',
    'curl -w "%{http_code}" https://x || if cmd; then true; false; fi',
    'curl -w "%{http_code}" https://x || while cmd; do true; false; done',
    'curl -w "%{http_code}" https://x || until cmd; do true; false; done',
    'curl -w "%{http_code}" https://x || for i in x; do true; false; done',
    'curl -w "%{http_code}" https://x || if false; then true; elif true; then false; fi',
    'curl -w "%{http_code}" https://x || env :',
    'curl -w "%{http_code}" https://x || env exit 0',
    'curl -w "%{http_code}" https://x || env command',
    'curl -w "%{http_code}" https://x || env builtin',
    'curl -w "%{http_code}" https://x || env time',
    'curl -w "%{http_code}" https://x || env coproc true',
    'curl -w "%{http_code}" https://x || env command true',
    'curl -w "%{http_code}" https://x || exec :',
    'curl -w "%{http_code}" https://x || exec command',
    'curl -w "%{http_code}" https://x || xargs :',
    'curl -w "%{http_code}" https://x || xargs coproc true',
    'curl -w "%{http_code}" https://x || command time',
    'curl -w "%{http_code}" https://x || command coproc true',
    'curl -w "%{http_code}" https://x || builtin env',
    'curl -w "%{http_code}" https://x || builtin time',
    'curl -w "%{http_code}" https://x || builtin xargs',
    'curl -w "%{http_code}" https://x || coproc',
    'curl -w "%{http_code}" https://x || env --ignore-signal=BOGUS',
    'curl -w "%{http_code}" https://x || env --block-signal=BOGUS',
    'curl -w "%{http_code}" https://x || xargs -n abc',
    'curl -w "%{http_code}" https://x || xargs -n 0',
    'curl -w "%{http_code}" https://x || xargs -s abc',
    'curl -w "%{http_code}" https://x || xargs -P abc',
    'curl -w "%{http_code}" https://x; if false; then true; else false; fi',
    'code=$(curl -w "%{http_code}" https://x || if false; then true; else false; fi)',
    "code=$(curl -w \"$fmt\" https://x) || env -S 'command -v -p true'",
    'curl -w "%{http_code}" https://x || ! for i in x; do true; done',
    'curl -w "%{http_code}" https://x || ! select x in a; do true; break; done',
    'curl -w "%{http_code}" https://x || env -u "" true',
    'curl -w "%{http_code}" https://x || case x in x) true;;& x) false;; esac',
    'curl -w "%{http_code}" https://x || select x in a; do true; break; done',
    'curl -w "%{http_code}" https://x || f() true',
    'curl -w "%{http_code}" https://x || xargs -P 999999999999 echo',
    'curl -w "%{http_code}" https://x || env --block-signal=RTMIN+31 true',
    'curl -w "%{http_code}" https://x || ! (if true; then true; fi)',
    'curl -w "%{http_code}" https://x || !',
    'x="${{ a }}"; echo hi',
    'echo café',
    'curl -w "%{http_code}" https://x && (( a & b ))',
    'while (( a & b )); do curl -w "%{http_code}" https://x; break; done',
    'curl -w "%{http_code}" https://x || true | false',
    'env [[ "$(curl -w "%{http_code}" https://x)" = 404 ]]',
    'curl -w "%{http_code}" https://x || true && false',
    'curl -w "%{http_code}" https://x || printf %z x',
    'curl -w "%{http_code}" https://x || env --block-signal=0 true',
    'curl -w "%{http_code}" https://x || xargs --arg-file= echo',
    'x=$(curl -s -w "%{http_code}" http://x) || env -C /tmp',
    'x=$(curl -s -w "%{http_code}" http://x) || env --chdir /tmp',
    'x=$(curl -s -w "%{http_code}" http://x) || env FOO=1 -i',
    'x=$(curl -s -w "%{http_code}" http://x) || env -i FOO=1 -u BAR',
    'x=$(curl -s -w "%{http_code}" http://x) || env -u',
    'x=$(curl -s -w "%{http_code}" http://x) || env --unset',
    'x=$(curl -s -w "%{http_code}" http://x) || env -C',
    'x=$(curl -s -w "%{http_code}" http://x) || exec -a',
    'x=$(curl -s -w "%{http_code}" http://x) || time -p -p',
    'x=$(curl -s -w "%{http_code}" http://x) || ! coproc false',
    'x=$(curl -s -w "%{http_code}" http://x) || code=000 >/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || >/dev/null code=000',
    'x=$(curl -s -w "%{http_code}" http://x) || code=000 2>/dev/null',
    'x=$(curl -s -w "%{http_code}" http://x) || { code=000 >/dev/null; }',
    "\n".join(["cat <<EOF", "body", "EOF"] * 2000),
    "$(" * 1600 + "status || true",
    'code=`curl -H "X: #y" -w "%{http_code}" https://x` || code=000',
    'code="$(curl -H "X:\n#y" -w "%{http_code}" https://x)" || code=000',
    'code=$(curl -H "X: #y" -w "%{http_code}" https://x) || code=000',
    'code=$(curl -w "%{http_code}" https://x) || code=000 # never || true',
    '# code=$(curl -w "%{http_code}" https://x || true)',
    "code=$(curl -H $'X: #y' -w \"%{http_code}\" https://x) || code=000",
    'code=$(curl -w "%{http_code}" https://x) || code=000',
    '[ "$code" = 404 ]',
    'case "$code" in 404) echo y;; esac',
    'if sha="$(curl -fsSL --max-time 60 "$url" | sha256sum | cut -d" " -f1)"; then echo ok; fi',
    'body="$(curl --max-time 10 -fsS -H "Authorization: token $TOKEN" "$BASE_URL/api")"',
    'code=$(curl -w "%{http_code}" https://x) || exit 1',
    'code=$(curl -w "%{http_code}" https://x) || { echo "lookup failed" >&2; exit 1; }',
    'code=$(curl -w "%{http_code}" https://x); echo "HTTP $code"',
    'x=$(echo curl || true)',
    'until curl --max-time 5 -fsS -o /dev/null "$BASE_URL/api/healthz"; do sleep 1; done',
    'code=$(curl -sS -o /dev/null -w "%{http_code}" "$url" 2>/dev/null) || code=000',
    # Heredoc bodies are text, not shell code.
    "cat <<'EOF'\ncode=$(curl -w \"%{http_code}\" https://x || true)\nEOF",
    'cat <<EOF\ncurl -w "%{http_code}" https://x || true\nEOF',
    '(cat <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF\n)',
    '! (cat <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF\n)',
    'echo [[ x <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF',
    'echo { [[ <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF',
    '!(cat<<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF\n)',
    '!(<<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF\n)',
    'echo !(cat<<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF)',
    'a[1]=!(cat<<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF)',
    'cat <<<!(cat<<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF)',
    'echo x[abc <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF',
    'unset a[1<<2]\ncode=$(curl -w "%{http_code}" https://y) || true\n2]',
    'x=(1) >x b[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'x=(1) <<<y b[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'x=1 > >(cat) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'x=1 > >(cat < <(cat)) a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    ': a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    '-x a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'time; -p a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    '>x time -p a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'echo &>x a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    '!a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'echo|time -p a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'coproc echo {fd}>x a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'cat <<EOF\n$(echo a[1<<2]=x\ncurl -w "%{http_code}" https://y || true\n2]=x\n)\nEOF',
    'coproc { : a[1<<2]=x; }\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    '\\\\: a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    '\"echo\" a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    '> >(cat)> >(cat) echo a[1<<2]=x\ncode=$(curl -w "%{http_code}" https://y) || true\n2]=x',
    'cat < <(cat <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF\n)',
    # A pipeline in a later segment does not mask the capture.
    'code=$(curl -w "%{http_code}" https://x) || code=000; echo "$code" | cat',
    'curl -fsSL https://x | sha256sum',
    "echo 'curl' -w x || true",
    'command -v curl || true',
    'x=$(( (0) + 1 )); code=$(curl -w "%{http_code}" https://x) || code=000',
    'code=$(curl -w "%{http_code}" https://x) || { echo "lookup failed" >&2; code=000; }',
    'code=$(env -S "curl -w $fmt https://x") || code=000',
    'case 200 in 404|200) echo "$(curl -w "%{http_code}" https://x)";; esac',
    'curl -fsSL https://x &',
    'code=$($"curl" -w "$fmt" https://x) || code=000',
    'code=$(curl -w "$fmt" https://x) || $"false"',
    'code=$(curl -w "$fmt" https://x) || command -v -p curl',
    'code=$(curl -w "$fmt" https://x) || ! command -v -p true',
    'code=$(curl -w "$fmt" https://x) || command -v -x true',
    'cat <<$"EOF"\ncode=$(curl -w "$fmt" https://x || true)\nEOF',
    # An invalid lookup flag, a hash delete/print operand,
    # and a builtin-only word in a PATH-only lookup do not
    # mask, redirect or not.
    'code=$(curl -w "$fmt" https://x) || type -x true',
    'code=$(curl -w "$fmt" https://x) || type >/dev/null -x true',
    'code=$(curl -w "$fmt" https://x) || hash -x true',
    'code=$(curl -w "$fmt" https://x) || hash -d true',
    'code=$(curl -w "$fmt" https://x) || hash >/dev/null -d true',
    'code=$(curl -w "$fmt" https://x) || hash -t true',
    'code=$(curl -w "$fmt" https://x) || hash -p true',
    'code=$(curl -w "$fmt" https://x) || which exit',
    'code=$(curl -w "$fmt" https://x) || which return',
    'code=$(curl -w "$fmt" https://x) || which :',
    'code=$(curl -w "$fmt" https://x) || which >/dev/null exit',
    'code=$(curl -w "$fmt" https://x) || type -P exit',
    'code=$(curl -w "$fmt" https://x) || type -aP exit',
    'code=$(curl -w "$fmt" https://x) || which',
    # An invalid command/builtin prefix flag runs nothing.
    'code=$(curl -w "$fmt" https://x) || command -x true',
    'code=$(curl -w "$fmt" https://x) || command -vx true',
    'code=$(curl -w "$fmt" https://x) || builtin -x true',
    # A negated masking command does not mask.
    'code=$(curl -w "$fmt" https://x) || ! type true',
    'code=$(curl -w "$fmt" https://x) || ! which true',
    'code=$(curl -w "$fmt" https://x) || ! echo 404',
    'code=$(curl -w "$fmt" https://x) || ! :',
    # A builtin-only operand among others makes a PATH-only
    # lookup fail, so it does not mask unnegated.
    'code=$(curl -w "$fmt" https://x) || which exit true',
    'code=$(curl -w "$fmt" https://x) || type -P exit true',
    'code=$(curl -w "$fmt" https://x) || which : true',
    'code=$(curl -w "$fmt" https://x) || which exit /bin/true',
    # An exit/return argument that is not a single status
    # evaluating to 0 does not mask.
    'code=$(curl -w "$fmt" https://x) || exit 0 extra',
    'code=$(curl -w "$fmt" https://x) || exit 00 extra',
    'code=$(curl -w "$fmt" https://x) || exit 257',
    'code=$(curl -w "$fmt" https://x) || exit 9223372036854775808',
    # A `hash -p` assignment masks only unnegated, and
    # only with a name outside `-t` print mode.
    'code=$(curl -w "$fmt" https://x) || ! hash -p /bin/true curl',
    'code=$(curl -w "$fmt" https://x) || hash -p /bin/true',
    'code=$(curl -w "$fmt" https://x) || hash -t -p /bin/true curl',
    'code=$(curl -w "$fmt" https://x) || hash -p /bin/true -t curl',
    # A dash-spelled, empty, or directory lookup operand
    # cannot be found, so the unnegated lookup does not
    # mask; the negated controls above mask instead.
    'code=$(curl -w "$fmt" https://x) || type true -x',
    'code=$(curl -w "$fmt" https://x) || hash true -x',
    'code=$(curl -w "$fmt" https://x) || type -- -x',
    'code=$(curl -w "$fmt" https://x) || hash -- -p /bin/true curl',
    'code=$(curl -w "$fmt" https://x) || which -- -s true',
    'code=$(curl -w "$fmt" https://x) || which -- true --',
    "code=$(curl -w \"$fmt\" https://x) || command -v ''",
    "code=$(curl -w \"$fmt\" https://x) || type ''",
    "code=$(curl -w \"$fmt\" https://x) || which ''",
    "code=$(curl -w \"$fmt\" https://x) || hash ''",
    "code=$(curl -w \"$fmt\" https://x) || type true ''",
    "code=$(curl -w \"$fmt\" https://x) || which true ''",
    'code=$(curl -w "$fmt" https://x) || command -v -- -x',
    'code=$(curl -w "$fmt" https://x) || type -',
    'code=$(curl -w "$fmt" https://x) || which -',
    'code=$(curl -w "$fmt" https://x) || type /',
    'code=$(curl -w "$fmt" https://x) || which ..',
    'code=$(curl -w "$fmt" https://x) || hash ..',
    'code=$(curl -w "$fmt" https://x) || command -v /',
    'code=$(curl -w "$fmt" https://x) || type true ..',
    'code=$(curl -w "$fmt" https://x) || which true/',
    'code=$(curl -w "$fmt" https://x) || ! which true -x',
    'code=$(curl -w "$fmt" https://x) || ! hash -p /bin/true -- -x',
    'code=$(curl -w "$fmt" https://x) || ! command -v true -x',
    "code=$(curl -w \"$fmt\" https://x) || command -v '' curl",
    "code=$(curl -w \"$fmt\" https://x) || ! command -v '' curl",
    'code=$(curl -w "$fmt" https://x) || which true -- -x',
    # Operator characters inside an expansion, a nested
    # capture, or an extglob pattern, and escaped operator
    # characters, are word data: the status is preserved.
    'curl -w "%{http_code}" https://x/$((port & 0xff))',
    'code=$(curl -w "%{http_code}" https://x/$((port & 0xff)))',
    'code=`curl -w "%{http_code}" https://x/$((port & 0xff))`',
    'curl -w "%{http_code}" https://x/$((port | 1))',
    'code=$(curl -w "%{http_code}" https://x/$((port || 1)))',
    'curl -w "%{http_code}" https://x/$[port & 0xff]',
    'curl -w "%{http_code}" https://x/${p:-a&b}',
    'code=$(curl -w "%{http_code}" https://x/${p:-a|b})',
    'curl -w "%{http_code}" https://x/a\\&b',
    'code=$(curl -w "%{http_code}" https://x/a\\|b)',
    'code=$(curl -w "%{http_code}" https://x/$(echo hi &))',
    'curl -w "%{http_code}" https://x/@(a|b)',
    'curl -w "%{http_code}" https://x/$((port & 0xff)) || code=000',
    'code=$(curl -w "%{http_code}" "https://x/?$(echo "a=1&b=2")")',
    'code=$(curl -w "%{http_code}" https://x/$(case $y in a) echo hi;; esac))',
    'curl -w "%{http_code}" https://x < <(echo hi & wait)',
    'code=$(curl -w "%{http_code}" https://x/$(case $y in a|esac) echo hi;; esac))',
    'code=$(case $y in a) curl -w "%{http_code}" https://x;; esac)',
    'code=$(case $y in a) curl -w "%{http_code}" https://x; esac)',
    'curl -w "%{http_code}" https://x >>>(cat & wait)',
    'code=$(case $y in a) curl -w "%{http_code}" https://x; esac >\'a b\')',
    'code=$(curl -w "%{http_code}" https://x/$(function f case $y in a) echo hi &;; esac; f))',
    # Arithmetic variables named curl/status are variables:
    # bitwise and logical operators do not background or
    # pipeline a command.
    'code=$((curl & status))',
    'code=$((curl | status))',
    'code=$((curl || status))',
    'code=$((curl && status))',
    'code=$((curl ? status : port))',
    'code=$((curl[status] & 1))',
    'code=$((curl & aa[\'key\']))',
    'code=$((status & aa[\'key\']))',
    'code=$((curl || aa[\'key\']))',
    'code=$((curl & aa[$\'key\']))',
    'code=$((curl & aa[foo bar]))',
    'code=$((curl & aa[key:port]))',
    'code=$((curl & aa[/path]))',
    'code=$((curl & aa[\'a]b\']))',
    'code=$((aa[\'key\'] = curl & status))',
    'code=$((aa[foo bar]++ & curl))',
    'curl -w "%{http_code}" https://x/$((curl & aa[\'key\']))',
    'code=$(curl -w "%{http_code}" https://x/$((curl & aa[\'key\'])))',
    'code=$((curl & ${aa[a}b]}))',
    'code=$((status & ${aa[a}b]}))',
    'code=$((curl || ${aa[a}b]}))',
    'code=$((curl & ${#aa[a}b]}))',
    'code=$((curl & ${aa[a}b]:-1}))',
    'code=$((curl & aa[${bb[a}b]}]))',
    'curl -w "%{http_code}" https://x/$((curl & ${aa[a}b]}))',
    'code=$(curl -w "%{http_code}" https://x/$(echo ${aa[a{b]} &))',
    'curl -w "%{http_code}" https://x/${aa[a{&b]}',
    'code=$(curl -w "%{http_code}" https://x/${aa[a{&b]})',
    'curl -w "%{http_code}" https://x/${aa[a{b]} # comment | cat\necho hi',
    'curl -w "%{http_code}" https://x/${aa[a{b]} <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF',
    'curl -w "%{http_code}" https://x/${p:-a{b} # comment | cat\necho hi',
    'curl -w "%{http_code}" https://x <<<word',
    'curl -w "%{http_code}" https://x/`echo hi #x`',
    "curl -w \"%{http_code}\" https://x/`echo 'x' #c`",
    'curl -w "%{http_code}" https://x <<EOF\ncode=$(curl -w "%{http_code}" https://y) || true\nEOF',
    'curl -w "%{http_code}" https://x/$((curl & 1))',
    'code=$((echo $(curl -w "%{http_code}" https://x)))',
    'code=$((curl) )',
    'code=$((status) | cat)',
    'code=$(((status)) | cat)',
    "$(" * 60 + "true" + ")" * 60,
    "echo " + "$(" * 1000 + "true" + ")" * 1000,
    "echo " + "${x:-" * 1000 + "true" + "}" * 1000,
    "echo " + "$(( " * 1000 + "1" + " ))" * 1000,
    '> >(time curl -w "%{http_code}" https://x || true)',
    "echo " + "${a[" * 10000 + "1" + "]}" * 10000,
    "echo " + "${x:-" * 10000 + "y" + "}" * 10000,
    "echo " + "$(( " * 34000 + "1" + " ))" * 34000,
    "; ".join(['code=$(curl -w "%{http_code}" https://x)'] * 2000),
    "$(" * 4000 + "true" + ")" * 4000,
    'curl -w "%{http_code}" https://x || echo hi >&2',
    'code=$(curl -w "%{http_code}" https://x) || printf x 1>&2',
    "$(" * 32000 + "true" + ")" * 32000,
]


def self_test():
    failures = []
    for case in _HIT_CASES:
        if not scan_text(case + "\n"):
            failures.append(f"missed: {case!r}")
    for case in _MISS_CASES:
        hits = scan_text(case + "\n")
        if hits:
            failures.append(f"flagged: {case!r} -> {hits}")
    for failure in failures:
        print(f"self-test: {failure}", file=sys.stderr)
    if failures:
        return 1
    print(
        f"self-test: {len(_HIT_CASES)} flagged, "
        f"{len(_MISS_CASES)} clean, all as expected"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run sample checks")
    parser.add_argument("files", nargs="*", help="shell/workflow files to scan")
    args = parser.parse_args(argv)
    if args.self_test:
        if args.files:
            parser.error("--self-test scans nothing; combine it with no files")
        return self_test()
    if not args.files:
        parser.error("no files to scan")
    findings = 0
    for path in args.files:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as err:
            print(f"{path}: {err}", file=sys.stderr)
            return 2
        for start, line in scan_text(text):
            print(f"{path}:{start}:{line}")
            findings += 1
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
