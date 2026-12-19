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
`command`/`builtin`/`exec`/`env` prefixes with their flags
(`-p`, `--`, `-i`, `-u VAR`, ...), with a redirect
anywhere among the prefix flags, lookup flags, and
operands not counting as argv, for the capture command,
the dispatch head, and the masking command alike; an
`env -S`/`--split-string` argument is argv, so the command
inside the split string resolves the same way, with the
remaining `env` arguments appended. A brace group
masks when its last command does. Heredoc bodies are
not shell code: a quoted-delimiter body is literal text, and
an unquoted body contributes only its expansions.

The scan is bounded: it sees direct `curl`/`status` command
words in captures. An alias, `eval`, a variable holding the
command, a renamed status helper, dispatch on a captured
variable whose status was never checked, `timeout`/`nice`
wrappers, `|| ((1))`/`|| test` masking, a lookup naming
only non-masking words (`command -v curl`), `which` flag
validity, an invalid `env`/`exec`/`time`/`xargs` prefix
flag, process substitution, and a heredoc nested inside
a capture are outside it; review owns those. A clean
scan means no listed shape matched.

Usage:
    scripts/check-curl-status.py FILE...
    scripts/check-curl-status.py --self-test

Findings print as `file:line:text`. Exit status is 1 when a
finding is reported, 0 when clean, 2 on a usage or read error.
"""

import argparse
import re
import shlex
import sys

_STATUS_WORD_RE = re.compile(r"http_code|response_code")
# Command words that read an HTTP status: curl itself, or a
# helper named `status` (path spellings decode to these).
_STATUS_COMMANDS = {"curl", "status"}
_DISPATCH_WORDS = {"[[", "[", "test", "case", "expr"}
# Words whose lookup (`command -v true`) exits 0 and masks.
_MASKING_WORDS = {"true", ":", "echo", "printf", "exit", "return"}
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
    # Stack of (kind, return_state): kind is "paren" for $( ),
    # "brace" for ${ }, "backquote" for ` `. return_state is
    # the quote state to resume when the construct closes.
    stack = []
    parens = []  # plain ( depth per paren context
    out = []
    start = 1
    line_no = 0
    heredocs = []  # (delimiter, quoted) bodies still to consume
    physical = text.split("\n")
    for index, raw in enumerate(physical):
        line_no = index + 1
        if heredocs:
            delimiter, quoted = heredocs[0]
            # Leading whitespace is stripped by a YAML block
            # scalar before the shell sees the script.
            if raw.strip() == delimiter:
                heredocs.pop(0)
            elif not quoted:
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
                    state = "normal"
                i += 1
                continue
            if state == "single":
                stripped.append(c)
                if c == "'":
                    # A backquote ends even inside quotes in it.
                    if stack and stack[-1][0] == "backquote":
                        pass
                    state = "normal"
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
                    stack.append((kind, "double"))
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
                    stack.append((kind, "backquote"))
                    parens.append(0)
                    state = "normal"
                    stripped.append(c + n)
                    i += 2
                    continue
                if c == "#" and _comment_starts(raw, i):
                    break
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
                stack.append((kind, "normal"))
                parens.append(0)
                stripped.append(c + n)
                i += 2
                continue
            if stack and stack[-1][0] == "brace":
                if c == "{":
                    parens[-1] += 1
                elif c == "}":
                    if parens[-1] > 0:
                        parens[-1] -= 1
                    else:
                        state = stack.pop()[1]
                        parens.pop()
                stripped.append(c)
                i += 1
                continue
            if stack and stack[-1][0] == "paren":
                if c == "(":
                    parens[-1] += 1
                elif c == ")":
                    if parens[-1] > 0:
                        parens[-1] -= 1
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
        out.append(line)
        joined = "\n".join(out)
        tail = joined.rstrip()
        continuation = (
            state != "normal"
            or bool(stack)
            or tail.endswith("\\")
            or tail.endswith("||")
            or tail.endswith("&&")
            or (tail.endswith("|") and not tail.endswith("||"))
        )
        if continuation and index + 1 < len(physical):
            continue
        if joined.strip():
            heredocs.extend(_heredocs_in(joined))
            yield start, joined
        out = []
    if out and "\n".join(out).strip():
        yield start, "\n".join(out)


def _comment_starts(raw, i):
    if i == 0:
        return True
    return raw[i - 1] in " \t;|&()<>"


def _heredocs_in(line):
    """Top-level heredocs a logical line opens, in order.

    Each entry is (delimiter, quoted). A `<<` inside quotes,
    a capture, or arithmetic is not a heredoc; `<<<` is a
    herestring and opens no body.
    """
    found = []
    i = 0
    depth = 0  # capture / arithmetic paren depth
    while i < len(line):
        c = line[i]
        n = line[i + 1] if i + 1 < len(line) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = line.find("'", i + 2)
            i = len(line) if end == -1 else end + 1
            continue
        if c in "'\"`":
            end = line.find(c, i + 1)
            i = len(line) if end == -1 else end + 1
            continue
        if c == "(":
            depth += 1
            i += 1
            continue
        if c == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0 and c == "<" and n == "<" and line[i + 2 : i + 3] != "<":
            rest = line[i + 2 :]
            match = re.match(r"-?[ \t]*((?:'[^']*'|\"[^\"]*\"|\\.|[^\s;|&()<>])+)", rest)
            if match:
                raw_delimiter = match.group(1)
                quoted = any(mark in raw_delimiter for mark in "'\"\\")
                found.append((_decode_word(raw_delimiter), quoted))
                i += 2 + match.end()
                continue
        i += 1
    return found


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


def _capture_spans(text):
    """All $( ) and backquote spans as (start, end) offsets.

    Nested captures are included. `$((` arithmetic is not a
    capture; a capture inside it still is.
    """
    spans = []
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
                i += 2
                continue
            if c == "'":
                state = "single"
            elif c == '"':
                state = "double"
            elif c == "$" and n == "(" and text[i + 2 : i + 3] != "(":
                end = _matching_paren(text, i + 1)
                if end is not None:
                    spans.append((i, end))
                    spans.extend(
                        (s + i + 2, e + i + 2)
                        for s, e in _capture_spans(text[i + 2 : end - 1])
                    )
                    i = end
                    continue
            elif c == "`":
                end = _matching_backquote(text, i)
                if end is not None:
                    spans.append((i, end))
                    spans.extend(
                        (s + i + 1, e + i + 1)
                        for s, e in _capture_spans(text[i + 1 : end - 1])
                    )
                    i = end
                    continue
            i += 1
            continue
        # Inside quotes, a capture still starts: "$(curl ...)"
        # and "`curl ...`" are captures in double quotes.
        if state == "double" and c == "\\" and n in '"\\$`':
            i += 2
            continue
        if state == "double" and c == "$" and n == "(" and text[i + 2 : i + 3] != "(":
            end = _matching_paren(text, i + 1)
            if end is not None:
                spans.append((i, end))
                spans.extend(
                    (s + i + 2, e + i + 2)
                    for s, e in _capture_spans(text[i + 2 : end - 1])
                )
                i = end
                continue
        if state == "double" and c == "`":
            end = _matching_backquote(text, i)
            if end is not None:
                spans.append((i, end))
                spans.extend(
                    (s + i + 1, e + i + 1)
                    for s, e in _capture_spans(text[i + 1 : end - 1])
                )
                i = end
                continue
        if state == "ansi" and c == "\\" and n:
            i += 2
            continue
        if (state in ("single", "ansi") and c == "'") or (
            state == "double" and c == '"'
        ):
            state = "normal"
        i += 1
    return spans


def _matching_paren(text, open_at):
    depth = 0
    i = open_at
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
                i += 2
                continue
            if c == "'":
                state = "single"
            elif c == '"':
                state = "double"
            elif c == "`":
                end = _matching_backquote(text, i)
                if end is None:
                    return None
                i = end
                continue
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
            continue
        if state == "double" and c == "\\" and n in '"\\$`':
            i += 2
            continue
        if state == "double" and c == "$" and n == "(":
            end = _matching_paren(text, i + 1)
            if end is None:
                return None
            i = end
            continue
        if state == "double" and c == "`":
            end = _matching_backquote(text, i)
            if end is None:
                return None
            i = end
            continue
        if state == "ansi" and c == "\\" and n:
            i += 2
            continue
        if (state in ("single", "ansi") and c == "'") or (
            state == "double" and c == '"'
        ):
            state = "normal"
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

    __slots__ = ("kind", "raw", "start", "end", "attached")

    def __init__(self, kind, raw, start, end, attached=False):
        self.kind = kind  # "word", "op", or "redirect"
        self.raw = raw
        self.start = start
        self.end = end
        # A redirect whose target is part of the token
        # (`2>/dev/null`), so no following word is consumed.
        self.attached = attached

    @property
    def word(self):
        return _decode_word(self.raw)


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
        if c == "\n":
            tokens.append(_Token("op", "\n", i, i + 1))
            i += 1
            continue
        two = text[i : i + 2]
        if two in ("||", "&&", ";;", "|&"):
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
        redirect = re.match(r"\d*(?:>>|>&|<>|>\||<<<?|<&|<|>)|&>>?", text[i:])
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
        if c in " \t\r\n;|&()<>":
            break
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = text.find("'", i + 2)
            i = len(text) if end == -1 else end + 1
            continue
        if c == "$" and n == '"':
            end = text.find('"', i + 2)
            i = len(text) if end == -1 else end + 1
            continue
        if c in "'\"":
            end = text.find(c, i + 1)
            i = len(text) if end == -1 else end + 1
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
            depth = 1
            i += 2
            while i < len(text) and depth:
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                i += 1
            continue
        if c in "<>" and n == "(":  # process substitution
            end = _matching_paren(text, i + 1)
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
        "args",
        "lookup",
        "lookup_failed",
        "negated",
    )

    def __init__(
        self, word, raw, end, args, lookup=None, lookup_failed=False, negated=False
    ):
        self.word = word
        self.raw = raw
        self.end = end
        self.args = args
        self.lookup = lookup
        self.lookup_failed = lookup_failed
        self.negated = negated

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
    try:
        words = shlex.split(text, posix=True)
    except ValueError:
        words = text.split()
    return [_Token("word", word, end, end) for word in words]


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
    tokens = list(tokens)
    negated = False
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "redirect":
            i = _skip_redirect(tokens, i)
            continue
        if token.kind == "op":
            if token.raw == "(":
                if i + 1 < len(tokens) and tokens[i + 1].raw == "(":
                    return _Resolved("(", "(", token.end, tokens[i + 1 :], negated=negated)
                i += 1
                continue
            return None
        word = token.word
        if word in _COMMAND_KEYWORDS or word == "{":
            if word == "!":
                negated = not negated
            i += 1
            continue
        if _ASSIGNMENT_RE.match(token.raw):
            i += 1
            continue
        if word in ("command", "builtin"):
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
                        tokens[i + 1 :],
                        lookup=None if failed else lookup,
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
                        tokens[i + 1 :],
                        lookup_failed=True,
                        negated=negated,
                    )
                i += 1
            continue
        if word == "exec":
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
                if flag == "-a":
                    i = _after_flag_arg(tokens, i)
                else:
                    i += 1
            continue
        if word == "env":
            i += 1
            while True:
                i = _skip_redirects(tokens, i)
                if i >= len(tokens) or tokens[i].kind != "word":
                    break
                flag = tokens[i].word
                if flag == "--":
                    i += 1
                    break
                if _ASSIGNMENT_RE.match(tokens[i].raw):
                    i += 1
                    continue
                if flag in ("-u", "--unset", "-C", "--chdir"):
                    i = _after_flag_arg(tokens, i)
                    continue
                # -S/--split-string: the argument is argv.
                # Separate, attached (`-S'...'`, `-iS...`),
                # and `--split-string=...` spellings splice
                # the split words in place of the flag, and
                # env-option parsing continues over them.
                split = None
                consumed = 1
                if flag in ("-S", "--split-string"):
                    arg = _skip_redirects(tokens, i + 1)
                    if arg < len(tokens) and tokens[arg].kind == "word":
                        split = tokens[arg].word
                        consumed = arg - i + 1
                elif flag.startswith("--split-string="):
                    split = flag[len("--split-string=") :]
                else:
                    cluster = re.match(r"^-[i0v]*S(.*)$", flag, re.DOTALL)
                    if cluster and cluster.group(1):
                        split = cluster.group(1)
                    elif cluster:
                        arg = _skip_redirects(tokens, i + 1)
                        if arg < len(tokens) and tokens[arg].kind == "word":
                            split = tokens[arg].word
                            consumed = arg - i + 1
                if split is not None:
                    end = tokens[i + consumed - 1].end
                    tokens[i : i + consumed] = _split_string_tokens(split, end)
                    continue
                if flag.startswith("-") and flag != "-":
                    i += 1
                    continue
                if flag == "-":
                    i += 1
                    continue
                break
            continue
        if word == "time":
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
                i += 1
            continue
        if word == "xargs":
            i += 1
            while True:
                i = _skip_redirects(tokens, i)
                if i >= len(tokens) or tokens[i].kind != "word":
                    break
                flag = tokens[i].word
                if not flag.startswith("-") or flag == "-":
                    break
                if flag in ("-I", "-n", "-P", "-L", "-s", "-E", "-a", "-d"):
                    i = _after_flag_arg(tokens, i)
                else:
                    i += 1
            continue
        return _Resolved(word, token.raw, token.end, tokens[i + 1 :], negated=negated)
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
    for position in _command_positions(tokens):
        resolved = _resolve_command(tokens, position)
        if resolved is None or not resolved.word:
            continue
        if resolved.word.rsplit("/", 1)[-1] in _STATUS_COMMANDS:
            return resolved.end, _write_out(resolved.args)
    return None


def _span_command(span_text):
    """(end_offset, write_out) when a capture runs curl/status."""
    if span_text.startswith("$(") and span_text.endswith(")"):
        inner, offset = span_text[2:-1], 2
    elif span_text.startswith("`") and span_text.endswith("`"):
        inner, offset = span_text[1:-1], 1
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
    end, write_out = found
    blanked = _blank_quoted(span_text)
    rest = blanked[end:]
    original_rest = span_text[end:]
    for op in re.finditer(r"\|\||&&|;|\n|(?<![<>&])&(?![&>])", rest):
        # A backgrounded curl loses its status to the
        # capture even with no following command.
        if op.group(0) == "&":
            return True
        # A quoted masking word blanks out, so the following
        # content check reads the original text at the same
        # offset.
        following = original_rest[op.end() :].strip(" \t\n)")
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


def _masking_rhs(rhs, semicolon):
    """True when the command after || or ; masks a status.

    The masking word resolves through the same assignment,
    redirect, and prefix spellings as any command word; a
    brace or subshell group masks when its last command does.
    """
    tokens = _tokens(rhs)
    if not tokens:
        return False
    first = tokens[0]
    if first.raw in ("{", "("):
        closer = "}" if first.raw == "{" else ")"
        depth = 0
        for at, token in enumerate(tokens):
            if token.raw == first.raw:
                depth += 1
            elif token.raw == closer:
                depth -= 1
                if depth == 0:
                    inner = rhs[first.end : token.start]
                    return _masking_group(inner, semicolon)
        return False
    resolved = _resolve_command(tokens, 0)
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
    if resolved.word in ("type", "which", "hash"):
        masks = _lookup_masking(resolved.word, resolved.args)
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
    if word in ("echo", "printf"):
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


def _masking_group(inner, semicolon):
    """True when a brace/subshell group's last command masks."""
    segments = []
    start = 0
    depth = 0
    for token in _tokens(inner):
        if token.raw in ("{", "("):
            depth += 1
        elif token.raw in ("}", ")"):
            depth -= 1
        elif depth == 0 and token.kind == "op" and token.raw in (
            ";",
            "\n",
            "&&",
            "||",
            "|",
            "&",
        ):
            segments.append(inner[start : token.start])
            start = token.end
    segments.append(inner[start:])
    for segment in reversed(segments):
        if segment.strip():
            return _masking_rhs(segment, semicolon)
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
    i = 0
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if c == "\\" and n:
            i += 2
            continue
        if c == "$" and n == "'":
            end = text.find("'", i + 2)
            i = len(text) if end == -1 else end + 1
            continue
        if c == "'":
            end = text.find("'", i + 1)
            i = len(text) if end == -1 else end + 1
            continue
        if c == "$" and text[i + 1 : i + 3] == "((":
            end = _matching_paren(text, i + 1)
            if end is not None and any(
                i < start and span_end <= end
                for (start, span_end) in spans
                if (start, span_end) in span_hit
            ):
                return True
            i += 3
            continue
        i += 1
    return False


def line_is_hit(text):
    spans = _capture_spans(text)
    span_hit = {}
    for start, end in spans:
        span_text = text[start:end]
        found = _span_command(span_text)
        if found:
            span_hit[(start, end)] = found[1]  # write_out
            if _masked_inside(span_text):
                return True
    # Masked line: outermost captures become a marker padded to
    # the same length, quotes blanked, offsets preserved.
    masked = list(_blank_quoted(text))
    outermost = [
        (s, e)
        for s, e in spans
        if not any(s2 <= s and e <= e2 and (s2, e2) != (s, e) for s2, e2 in spans)
    ]
    for start, end in outermost:
        for at in range(start, end):
            masked[at] = " "
        masked[start] = "\x01" if (start, end) in span_hit else "\x02"
    masked = "".join(masked)
    # Dispatch: a segment whose command is a dispatch construct
    # and which contains a status capture. Arithmetic
    # expansion around a capture counts wherever it sits.
    if _arithmetic_hit(text, spans, span_hit):
        return True
    for seg_start, seg_end in _segments(masked):
        if "\x01" not in masked[seg_start:seg_end]:
            continue
        # The segment in original text, captures marked, so a
        # quoted dispatch head still decodes.
        segment = list(text[seg_start:seg_end])
        for start, end in outermost:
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
                return True
    # Masking outside the capture: a status word, a write-out
    # capture, or a write-out curl command on the line, whose
    # status a following `||`, `;`, newline, pipeline, or
    # background `&` replaces.
    line_command = _status_command(text)
    if (
        _STATUS_WORD_RE.search(text)
        or any(span_hit.values())
        or (line_command and line_command[1])
    ):
        for op in re.finditer(
            r"\|\||;|\n|(?<!\|)\|(?!\|)|(?<![<>&])&(?![&>])", masked
        ):
            if op.group(0) in ("|", "&"):
                # A pipeline replaces the status with the next
                # command's, and a background `&` drops it,
                # when either is in the trigger's own command
                # segment. A pipeline needs a following
                # command; a background `&` does not.
                seg_start = max(
                    masked.rfind(sep, 0, op.start()) for sep in (";", "\n", "&&", "||")
                )
                segment = text[seg_start + 1 : op.start()]
                trigger_here = (
                    _STATUS_WORD_RE.search(segment)
                    or any(
                        write_out and seg_start < start < op.start()
                        for (start, _end), write_out in span_hit.items()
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
            if _masking_rhs(text[op.end() :], semicolon=op.group(0) != "||"):
                return True
    return False


def scan_text(text):
    return [
        (start, " ".join(line.split()))
        for start, line in logical_lines(text)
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
    "code=$(curl -w \"$fmt\" https://x) || env -S 'command -v -p true'",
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
]

_MISS_CASES = [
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
