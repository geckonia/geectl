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
  following `||`, `&&`, `;`, newline, or background command,
  or, for a write-out (`-w`/`--write-out`/`http_code`)
  capture, by a pipeline;
- a dispatch construct (`[ ]`, `[[ ]]`, `test`, `case`,
  `expr`, `(( ))`, `$(( ))`) whose segment contains such a
  capture, whatever negation, flag, or value prefix precedes
  it;
- an `http_code`/`response_code` line, or a curl write-out
  line, masked outside the capture by `|| true`/`:`/`echo`/
  `printf`/`exit 0` (quoted, escaped, ANSI-C, path, and
  `command` spellings included) or by a following `; true`.

The scan is bounded: it sees direct `curl`/`status` command
words in captures. An alias, `eval`, a variable holding the
command, a renamed status helper, and dispatch on a captured
variable whose status was never checked are outside it;
review owns those. A clean scan means no listed shape
matched.

Usage:
    scripts/check-curl-status.py FILE...
    scripts/check-curl-status.py --self-test

Findings print as `file:line:text`. Exit status is 1 when a
finding is reported, 0 when clean, 2 on a usage or read error.
"""

import argparse
import re
import sys

# A command word that reads an HTTP status: curl itself, in
# any path spelling, or a helper named `status`.
_COMMAND_RE = re.compile(r"(?:[^\s;|&(){}'\"]*/)?(curl|status)(?![\w-])")
_WRITE_OUT_RE = re.compile(r"(?:^|\s)(?:-w|--write-out)(?=[\s=]|$)")
_STATUS_WORD_RE = re.compile(r"http_code|response_code")
# Words that may precede the command word without changing
# which command runs.
_COMMAND_PREFIXES = {"command", "builtin", "exec", "env", "xargs", "!"}
_DISPATCH_WORDS = ("[[", "[", "test", "case", "expr", "((")
_SEGMENT_PREFIXES = {"if", "then", "else", "elif", "while", "until", "!", "{", "("}


def logical_lines(text):
    """Yield (start_line, text) logical lines, comments stripped.

    Quote, ANSI-C-quote, backquote, and `$( )`/`${ }` state
    carries across physical lines, so a `#` inside a quoted
    header value or a multiline string is data, and a comment
    inside a capture — including a backquote capture nested in
    double quotes — is stripped like one at the top level.
    Continuation backslashes and trailing `||`/`&&`/`|` join
    lines; newlines inside a joined line stay as separators.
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
    physical = text.split("\n")
    for index, raw in enumerate(physical):
        line_no = index + 1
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
            yield start, joined
        out = []
    if out and "\n".join(out).strip():
        yield start, "\n".join(out)


def _comment_starts(raw, i):
    if i == 0:
        return True
    return raw[i - 1] in " \t;|&()<>"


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


def _command_at(blanked, match):
    """True when the matched command word is in command position."""
    before = blanked[: match.start()].rstrip()
    if not before:
        return True
    if before[-1] in "({;|&`":
        return True
    word = re.search(r"([^\s;|&(){}]+)$", before)
    if not word:
        return True
    prev = word.group(1)
    if prev in _COMMAND_PREFIXES or prev in _SEGMENT_PREFIXES:
        return True
    # An env assignment before the command: env FOO=1 curl.
    if "=" in prev and re.search(r"(?:^|[\s;|&({])env\s", before):
        return True
    return False


def _span_command(span_text):
    """(match, write_out) when a capture runs curl/status."""
    blanked = _blank_quoted(span_text)
    for match in _COMMAND_RE.finditer(blanked):
        if _command_at(blanked, match):
            write_out = bool(
                _WRITE_OUT_RE.search(blanked)
                or _STATUS_WORD_RE.search(span_text)
            )
            return match, write_out, blanked
    return None


def _masked_inside(span_text):
    found = _span_command(span_text)
    if not found:
        return False
    match, write_out, blanked = found
    rest = blanked[match.end() :]
    original_rest = span_text[match.end() :]
    for op in re.finditer(r"\|\||&&|;|\n|(?<![<>&])&(?![&>])", rest):
        # A quoted masking word blanks out, so the following
        # content check reads the original text at the same
        # offset.
        following = original_rest[op.end() :].strip(" \t\n)")
        if following:
            return True
    if write_out and re.search(r"(?<!\|)\|(?!\|)", rest):
        return True
    return False


def _decode_word(text):
    """Decode one shell word: quotes, escapes, ANSI-C escapes."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "$" and text[i + 1 : i + 2] == "'":
            end = text.find("'", i + 2)
            if end == -1:
                break
            body = text[i + 2 : end]
            out.append(
                re.sub(
                    r"\\x([0-9a-fA-F]{1,2})|\\u([0-9a-fA-F]{1,4})|\\(.)",
                    lambda m: chr(int(m.group(1) or m.group(2), 16))
                    if m.group(1) or m.group(2)
                    else m.group(3),
                    body,
                )
            )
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


def _masking_rhs(rhs, semicolon):
    """True when the command after || or ; masks a status."""
    text = rhs.lstrip(" \t\n")
    negated = False
    while True:
        if text[:1] in ("{", "("):
            text = text[1:].lstrip(" \t\n")
            continue
        if text.startswith("!") and text[1:2] in (" ", "\t", "\n"):
            negated = not negated
            text = text[1:].lstrip(" \t\n")
            continue
        word_match = re.match(r"[^\s;|&()<>]+", text)
        if not word_match:
            return False
        word = _decode_word(word_match.group(0))
        if word in ("command", "builtin", "env"):
            text = text[word_match.end() :].lstrip(" \t\n")
            continue
        break
    word = word.rsplit("/", 1)[-1]
    rest = text[word_match.end() :]
    if word == "true":
        return not negated
    if word == "false":
        return negated
    if word == ":":
        return True
    if word in ("echo", "printf"):
        # A diagnostic to stderr is not a fallback value; after
        # a semicolon an echo is logging, not masking.
        if semicolon or ">&2" in rest.split(";")[0]:
            return False
        return True
    if word in ("exit", "return"):
        arg = re.match(r"\s+([^\s;|&()<>]+)", rest)
        return bool(arg) and _decode_word(arg.group(1)) == "0"
    return False


def line_is_hit(text):
    spans = _capture_spans(text)
    span_hit = {}
    for start, end in spans:
        span_text = text[start:end]
        if _span_command(span_text):
            span_hit[(start, end)] = True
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
    if re.search(r"\$\(\([^)]*\x01", masked):
        return True
    for segment in re.split(r";|\n|&&|\|\||(?<!\|)\|(?!\|)", masked):
        if "\x01" not in segment:
            continue
        words = segment.strip().split()
        while words and words[0] in _SEGMENT_PREFIXES:
            words.pop(0)
        if not words:
            continue
        head = words[0]
        # `test`/`case`/`expr` need a word boundary; `[`,
        # `[[`, and `((` may touch the capture directly.
        if head in _DISPATCH_WORDS or head.startswith(("[", "((")):
            return True
    # Masking outside the capture.
    if _STATUS_WORD_RE.search(text) or (
        _span_command(text) and _WRITE_OUT_RE.search(_blank_quoted(text))
    ):
        for op in re.finditer(r"\|\||;|\n", masked):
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
