#!/usr/bin/env python3
"""Allowlist guard for curl HTTP-status captures.

A failed curl transfer can still print an HTTP status, so a
printed status is only a confirmed answer when curl's exit
status is checked. Instead of parsing shell to find every
masking shape, this guard inverts the check: the only
permitted shape is the canonical capture

    code="$(curl ... -w '%{http_code}' ...)" || code=000

Any other status write-out (a -w/--write-out option in any
format, including a variable, or a -K/--config file that
can carry one), status-helper capture, or dispatch
directly on a curl capture fails, and the fix is to use
the canonical shape. Dispatch on the variable afterwards
is safe because the capture's status was handled. A plain
assignment capture may pipe curl only when the file sets
pipefail before it, so the pipeline carries curl's exit
status. A capture split across lines is joined and checked
as one logical line, and quoting is stripped before
scrutiny, so neither splitting nor quoting a command or
option name hides a capture; the permitted shapes are
matched on the raw text, so a quoted capture fails
conservatively. Indirect shapes (eval, a variable holding
the command, a helper under another name, a default curl
config) are outside the scan; review owns those, as with
any lint.

Usage:
    scripts/check-curl-status.py FILE...
    scripts/check-curl-status.py --self-test
"""

import re
import sys

# var="$(curl ...)" || var=000, or var="$(status ...)" ||
# var=000 for a status helper (same variable both sides,
# checked in code; the capture may not nest a command
# substitution or a pipeline, which would replace the status)
# Capture arguments: quoted spans may contain a closing
# paren; a nested capture in them is rejected separately.
_ARGS = r"(?P<args>(?:'[^']*'|\"[^\"]*\"|[^'\")])*)"
_CANONICAL = re.compile(
    r'^\s*(?P<var>[A-Za-z_][A-Za-z0-9_]*)="\$\(\s*(?:curl|status)\s'
    + _ARGS
    + r'\)"\s*\|\|\s*(?P=var)=000\s*$'
)
# Plain or condition assignment capture: var="$(curl ...)"
# (no status write-out; the assignment or condition carries
# the exit status). The tail is exact: end of line, or the
# condition's ; then / ; do. Anything after the capture is
# a separate statement and belongs on its own line, where
# it is checked on its own.
_ASSIGN_CAPTURE = re.compile(
    r"^\s*(?:(?:if|elif|while|until)\s+!?\s*)?"
    r"[A-Za-z_][A-Za-z0-9_]*=\"\$\(\s*curl\s"
    + _ARGS
    + r"\)\""
    r"\s*(?:;\s*(?:then|do))?\s*$"
)
_WRITE_OUT = re.compile(r"%\{(?:http_code|response_code)\}")
# An option that can carry a write-out: -w/--write-out in
# any format (separate, attached, a short cluster, or a
# variable), or -K/--config, whose file can carry one out
# of sight of the line. Only meaningful on a curl line, so
# grep -w stays clean.
_WRITE_OUT_OPTION = re.compile(
    r"(?<!\S)(?:--(?:write-out|config)(?:=|\s|$)|-[A-Za-z]*[wK])"
)
_CURL = re.compile(r"\bcurl\b(?!-)")
# Capture openers, including the ${ command; } form.
_CAPTURE_OPENER = re.compile(r"\$\(|`|[<>]\(|\$\{[\s|]")
# Command prefixes that can precede a status helper:
# env assignments, redirects and wrapper commands with
# their options and plain arguments, plus a shell -c or
# env -S string whose first word is the helper.
_PREFIX = (
    r"(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S+)\s+"
    r"|(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\})?"
    r"(?:>>?|<<<|<<|<|>&|<&|&>>?)\s*\S+\s+"
    r"|(?:command|builtin|exec|env|sudo|nice|timeout|stdbuf|nohup|time"
    r"|setsid|xargs|flock)"
    r"(?:\s+(?:-\S+(?:\s+(?:'[^']*'|\"[^\"]*\"|[^-]\S*))?"
    r"|[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S+)"
    r"|'[^']*'|\"[^\"]*\"|[^\s;|&()]+))*\s+"
    r"|(?:bash|sh|zsh)\s+-c\s+['\"]?"
    r"|env\s+-S\s+['\"]?)*"
)
# A status helper in command position: at the start of a
# capture, or after a separator, pipe, negation, group or
# condition keyword inside one, behind any prefix. The
# helper name carries status as a component, so
# http-status, get_status and status_code count; a plain
# argument (git status, echo status) does not.
_STATUS_COMMAND = re.compile(
    r"(?:\$\(|`|[<>]\(|\$\{[\s|]|;|\||&|\(|\)|\{|\n|!"
    r"|\b(?:then|do|else|if|elif|while|until)\b)\s*"
    + _PREFIX
    + r"(?:\S*[-/_])?status(?:[-_]\w+)?(?![\w=-])"
)
# A nested capture inside an allowed capture's arguments
# discards the inner command's exit status.
_NESTED = re.compile(r"\$\(|`|[<>]\(|\$\{[\s|]")


def _dequote(text):
    """Text with shell quoting removed, for scrutiny only.

    Quoting a command or option name ('status', c'url',
    $'status', '-w', st\\atus) does not change what runs, so
    detection sees through it. Whitespace and metacharacters
    inside quotes (or escaped) become a placeholder, so a
    quoted value stays one token: FOO="a b" status and
    FOO='' status keep the assignment prefix, and a quoted
    separator does not invent a command position. The
    allowed shapes are still matched on the raw text, so a
    quoted capture fails conservatively instead of passing.
    """

    def quoted(match):
        body = re.sub(r"[\s;|&()<>]", "\x01", match.group(1))
        return body or "\x01"

    def double_quoted(match):
        # A ${ command; } capture inside double quotes is
        # code, not a quoted value: keep its separators.
        if re.search(r"\$\{[\s|]", match.group(1)):
            return match.group(1)
        return quoted(match)

    text = re.sub(r"\\([\s;|&()<>$`\"'])", "\x01", text)
    text = re.sub(r"\$'([^']*)'", quoted, text)
    text = re.sub(r'\$"((?:[^"$`]|\$(?!\())*)"', double_quoted, text)
    text = re.sub(r"'([^']*)'", quoted, text)
    text = re.sub(r'"((?:[^"$`]|\$(?!\())*)"', double_quoted, text)
    text = re.sub(r"\$['\"]", "", text)
    text = text.replace("'", "").replace('"', "")
    return re.sub(r"\\(?=[A-Za-z])", "", text)


_HEREDOC = re.compile(
    r"<<(-)?[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'"
    r'|"([A-Za-z_][A-Za-z0-9_]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))'
    r"(?![\w)])"
)
_WORD = re.compile(r"[A-Za-z0-9_]")


def _open_constructs(text, initial_quote=None):
    """Unclosed shell constructs at the end of text.

    A capture split across lines is joined until it closes,
    so this tracks the frames that can span lines: capture,
    subshell, backquote and ${ frames, each with its own
    quote state. A paren in quotes, a comment or a heredoc
    body does not close a capture, and neither does a case
    pattern's ). Returns (depth, saw_capture, heredocs,
    quote, in_comment, in_heredoc_body, in_case): depth is
    the unclosed frame count, heredocs the pending
    delimiters, quote the root frame's open quote.
    """
    # frame: [kind, quote, ansi_c]
    stack = [["root", initial_quote, False]]
    cases = []  # stack depth when each case started
    heredocs = []
    saw_capture = False
    word = ""
    word_token = ""
    last_token = ""
    in_comment = False
    in_heredoc_body = False

    def finish_word():
        nonlocal word, last_token
        if not word:
            return
        if word == "case" and word_token in (
            "", ";", "|", "&", "(", ")", "{", "!", "\n",
            "then", "do", "else", "if", "elif", "while", "until",
        ):
            cases.append(len(stack))
        elif word == "esac" and cases:
            cases.pop()
        last_token = word
        word = ""

    for line in text.split("\n"):
        in_comment = False
        in_heredoc_body = False
        if heredocs:
            delim, strip_tabs = heredocs[0]
            body = line.lstrip("\t") if strip_tabs else line
            if body == delim:
                heredocs.pop(0)
            in_heredoc_body = True
            word = ""
            last_token = "\n"
            continue
        index = 0
        while index < len(line):
            ch = line[index]
            kind, quote, ansi = stack[-1]
            if quote == "'":
                if ansi and ch == "\\":
                    index += 2
                    continue
                if ch == "'":
                    stack[-1][1] = None
                    stack[-1][2] = False
                index += 1
                continue
            if ch == "\\":
                finish_word()
                index += 2
                continue
            if quote == '"':
                if line.startswith("$(", index) or ch == "`":
                    stack.append(
                        ["capture" if ch == "$" else "backquote", None, False]
                    )
                    saw_capture = True
                    index += 2 if ch == "$" else 1
                    continue
                if line.startswith("${", index):
                    stack.append(["brace", None, False])
                    index += 2
                    continue
                if ch == '"':
                    stack[-1][1] = None
                index += 1
                continue
            # Unquoted.
            if _WORD.match(ch) and kind != "brace":
                if not word:
                    word_token = last_token
                word += ch
                index += 1
                continue
            finish_word()
            if ch == "'":
                stack[-1][1] = "'"
            elif ch == '"':
                stack[-1][1] = '"'
            elif ch == "#" and kind != "brace" and (
                index == 0 or line[index - 1] in " \t;|&()<>"
            ):
                in_comment = True
                break
            elif line.startswith("$(", index) or (
                ch in "<>"
                and line[index + 1:index + 2] == "("
                and not line.startswith("<<", index)
            ):
                stack.append(["capture", None, False])
                saw_capture = True
                index += 1
            elif line.startswith("${", index):
                stack.append(["brace", None, False])
                index += 1
            elif line.startswith("$'", index):
                stack[-1][1] = "'"
                stack[-1][2] = True
                index += 1
            elif line.startswith('$"', index):
                stack[-1][1] = '"'
                index += 1
            elif line.startswith("<<<", index):
                index += 2
            elif line.startswith("<<", index) and kind != "brace":
                match = _HEREDOC.match(line, index)
                if match:
                    delim = (
                        match.group(2) or match.group(3) or match.group(4)
                    )
                    heredocs.append((delim, bool(match.group(1))))
                    index = match.end() - 1
                else:
                    index += 1
            elif ch == "`":
                if kind == "backquote":
                    stack.pop()
                else:
                    stack.append(["backquote", None, False])
                    saw_capture = True
            elif ch == "(":
                stack.append(["subshell", None, False])
            elif ch == ")":
                if kind in ("capture", "subshell") and not (
                    cases and len(stack) == cases[-1]
                ):
                    stack.pop()
            elif ch == "}" and kind == "brace":
                stack.pop()
            if not ch.isspace():
                last_token = ch
            index += 1
        finish_word()
        last_token = "\n"
    return (
        len(stack) - 1,
        saw_capture,
        heredocs,
        stack[0][1] if len(stack) == 1 else None,
        in_comment,
        in_heredoc_body,
        bool(cases),
    )


def _continues(text):
    """True when the logical line continues on the next line."""
    depth, saw_capture, heredocs, quote, in_comment, in_body, in_case = (
        _open_constructs(text)
    )
    if depth > 0 or (saw_capture and (heredocs or in_case)):
        return True
    if in_comment or in_body:
        return False
    last = text.rsplit("\n", 1)[-1]
    trailing = len(last) - len(last.rstrip("\\"))
    return trailing % 2 == 1 and quote != "'"


def _logical_lines(text):
    """(line number, logical line) pairs.

    Physical lines are joined while a capture or other
    construct is unclosed or the line ends in a backslash
    continuation, so a split capture is checked as one.
    """
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start = index
        joined = lines[index]
        if not joined.strip().startswith("#"):
            while index + 1 < len(lines) and _continues(joined):
                index += 1
                joined += "\n" + lines[index]
        yield start + 1, joined
        index += 1


def _masked(args):
    """Unquoted pipeline/separator inside a capture."""
    args = re.sub(r"'[^']*'|\"[^\"]*\"", "", args).strip()
    return bool(re.search(r"[|;&\n]", args))


def check_line(line):
    """True when the logical line is clean.

    A curl/status capture is only permitted in assignment
    position: canonical (|| var=000) for a status write-out,
    plain or condition assignment otherwise. Dispatch or any
    other use of a capture inline flags. Scrutiny sees
    through quoting; the permitted shapes do not.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return True
    logical = line.replace("\\\n", "")
    scrutiny = _dequote(logical)
    write_out = _WRITE_OUT.search(scrutiny) or (
        _CURL.search(scrutiny) and _WRITE_OUT_OPTION.search(scrutiny)
    )
    # A line is scrutinised when a capture opener is
    # followed by curl anywhere (a closing paren before it,
    # in a quoted string or a case pattern, does not hide
    # it) or by a status helper in command position. The
    # allowed shapes are matched separately; anything else
    # on such a line belongs on its own line.
    opener = _CAPTURE_OPENER.search(scrutiny)
    capture = opener and (
        _CURL.search(scrutiny, opener.end())
        or _STATUS_COMMAND.search(scrutiny, opener.start())
    )
    if not (write_out or capture):
        return True
    canonical = _CANONICAL.match(logical)
    if canonical:
        args = canonical.group("args")
        return not _masked(args) and not _NESTED.search(args)
    if write_out:
        return False
    assign = _ASSIGN_CAPTURE.match(logical)
    if not assign:
        return False
    # A pipeline here is carried by pipefail in the
    # condition/assignment status, which check_text
    # requires the file to set; ;, &, || and a second
    # command on the next line mask it outright. A newline
    # next to the pipeline bar is the same pipeline.
    args = assign.group("args")
    bare = re.sub(r"'[^']*'|\"[^\"]*\"", "", args).strip()
    if "||" in bare:
        return False
    bare = re.sub(r"\s*\n\s*(\|)", r"\1", bare)
    bare = re.sub(r"(\|)\s*\n\s*", r"\1", bare)
    return not _NESTED.search(args) and not re.search(r"[;&\n]", bare)


def _pipeline_assign(line):
    assign = _ASSIGN_CAPTURE.match(line.replace("\\\n", ""))
    if not assign:
        return False
    args = re.sub(r"'[^']*'|\"[^\"]*\"", "", assign.group("args"))
    return "|" in args


# Only a set statement in statement position counts: a set
# inside a capture, a shell -c string, a condition or a
# heredoc body does not set pipefail for the file, the last
# set on a line wins, and credit resets at each workflow
# step, which is a separate shell.
_STEP = re.compile(r"^\s*(?:-\s+(?:name|uses|run):|run:)")


def _pipefail_update(scrutiny, pipefail):
    for segment in scrutiny.split(";"):
        tokens = segment.split()
        if tokens[:1] == ["run:"]:
            tokens = tokens[1:]
        if tokens[:1] != ["set"]:
            continue
        index = 1
        while index < len(tokens):
            token = tokens[index]
            if token in ("&&", "||", "|", "--"):
                break
            if re.fullmatch(r"[-+][A-Za-z]*o", token) and (
                index + 1 < len(tokens)
            ):
                if tokens[index + 1] == "pipefail":
                    pipefail = token[0] == "-"
                index += 1
            index += 1
    return pipefail


def check_text(text):
    hits = []
    pipefail = False
    heredocs = []
    quote = None
    for number, line in _logical_lines(text):
        if heredocs:
            delim, strip_tabs = heredocs[0]
            body = line.lstrip("\t") if strip_tabs else line
            if body == delim:
                heredocs.pop(0)
        elif quote is None:
            if _STEP.match(line):
                pipefail = False
            pipefail = _pipefail_update(
                _dequote(line.replace("\\\n", "")), pipefail
            )
        if not check_line(line) or (
            _pipeline_assign(line) and not pipefail
        ):
            hits.append((number, " ".join(line.split())))
        depth, _saw, pending, quote, _c, _b, _case = _open_constructs(
            line, quote
        )
        if not heredocs:
            heredocs = pending
        if depth > 0:
            quote = None
    return hits


_CLEAN = [
    'code="$(curl -s -o /dev/null -w \'%{http_code}\' "$url")" || code=000',
    '  readiness_code="$(curl -sS -w "%{http_code}" "$BASE/about" 2>/dev/null)" || readiness_code=000',
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then',
    'case "$code" in 200) ;; esac',
    'curl -fsSL -o /tmp/x.tar.gz "$url"',
    'code="$(status "$url")" || code=000',
    'body="$(curl -fsS "$url")"',
    'code="$(curl -s -w "$fmt" "$url")" || code=000',
    'status="$(git status --porcelain)"',
    'grep -w pattern file',
    '# code="$(curl -w %{http_code})" in a comment',
    'code="$(curl -s -K cfg -w \'%{http_code}\' "$url")" || code=000',
    'x="$(echo status)"',
    'for cmd in git curl; do',
    'sphinx_dir_status "$dir"',
    "x=\"$(echo 'status')\"",
    "x=\"$(\ngit rev-parse HEAD\n)\"",
    "body=\"$(\ncurl -fsS \"$url\"\n)\"",
    "code=\"$(\ncurl -s -w '%{http_code}' \"$url\"\n)\" || code=000",
    "code=\"$(curl -s \\\n-w '%{http_code}' \"$url\")\" || code=000",
    "x=\"$(\ncase $y in\nx) echo one ;;\n*) echo other ;;\nesac\n)\"",
    "x=\"$(echo 'a; status')\"",
    "body=\"$(curl -fsS -H 'X: -w foo' \"$url\")\"",
    "code=\"$(curl -s -H 'X: )' -w '%{http_code}' \"$url\")\" || code=000",
    'x="${status}"',
]
_FLAGGED = [
    'code="$(curl -s -w \'%{http_code}\' "$url")"',
    'code="$(curl -s -w \'%{http_code}\' "$url")" || true',
    'code="$(curl -s -w \'%{http_code}\' "$url")" || other=000',
    '[ "$(curl -s -w \'%{http_code}\' "$url")" = 404 ]',
    'case "$(curl -s -w \'%{http_code}\' "$url")" in 404) ;; esac',
    'code="$(curl -s -w \'%{http_code}\' "$url" | cat)" || code=000',
    'code="$(curl -s -w "%{http_code}" "$url" || true)" || code=000',
    'curl -s -w "%{http_code}" "$url"',
    'code=`curl -s -w %{http_code} "$url"`',
    'test "$(curl -s "$url")" = ok',
    'code="$(curl -s -w "%{http_code}" "$url"; true)" || code=000',
    'code="$(status "$url"; true)" || code=000',
    'if [ "$(curl -s "$url")" = ok ]; then',
    'while [ "$(curl -s "$url")" != ok ]; do sleep 1; done',
    'else [ "$(curl -s "$url")" = ok ]',
    '{ [ "$(curl -s "$url")" = ok ]; }',
    '(( $(curl -s "$url") == 200 ))',
    'echo "$(curl -s "$url")"',
    'curl -s -o /dev/null -w "%{http_code}" "$url" || true',
    'local code="$(curl -s -w "%{http_code}" "$url")" || code=000',
    'local body="$(curl -fsS "$url")"',
    'body="$(curl -fsS "$url" || echo ok)"',
    '[ "$(/usr/bin/curl -s "$url")" = ok ]',
    '[ "$(command curl -s "$url")" = ok ]',
    '[ "$(env curl -s "$url")" = ok ]',
    'code="$(curl -s -w "$fmt" "$url")"',
    'body="$(curl -fsS "$url")"; [ "$(curl -s "$url")" = ok ]',
    '[ "`status x`" = 200 ]',
    '[ "$(env FOO=1 curl -s "$url")" = ok ]',
    'code="$(curl -s --write-out "$fmt" "$url")"',
    'code="$(curl -sw "$fmt" "$url")"',
    'curl -s -w "$fmt" "$url"',
    '[ "$(env FOO=1 status "$url")" = 200 ]',
    '[ "`env FOO=1 status x`" = 200 ]',
    '[ "$(FOO=1 status "$url")" = 200 ]',
    'body="$(curl -fsS "$url")"; echo "$body"',
    'if body="$(curl -fsS "$url")"; then [ "$(curl -s "$url")" = ok ]; fi',
    "code=\"$(curl -s -w '%{http_code}' `curl -s \"$url\"`)\" || code=000",
    'body="$(curl -fsS "$(curl -s "$url")")"',
    'diff <(curl -s "$url") expected',
    '[ "$(timeout 5 curl -s "$url")" = ok ]',
    '[ "$(env FOO="a b" status "$url")" = 200 ]',
    '[ "$(echo x | status)" = 200 ]',
    '[ "$(foo; status x)" = 200 ]',
    '[ "$(foo && status x)" = 200 ]',
    '[ "$(foo || status x)" = 200 ]',
    '[ "$(! status x)" = 200 ]',
    '[ "$( (status x) )" = 200 ]',
    '[ "$({ status x; })" = 200 ]',
    '[ "$(if status x; then echo 200; fi)" = 200 ]',
    '[ "$(while status x; do echo 200; done)" = 200 ]',
    'diff <(echo x | status) expected',
    '[ "`echo x | status`" = 200 ]',
    '[ "$(xargs status)" = 200 ]',
    '[ "$(setsid status x)" = 200 ]',
    '[ "$(flock /tmp/l status x)" = 200 ]',
    '[ "$(bash -c "status x")" = 200 ]',
    '[ "$(env -S "status x")" = 200 ]',
    '[ "$(get_status x)" = 200 ]',
    '[ "$(status_code x)" = 200 ]',
    '[ "$(http-status x)" = 200 ]',
    '[ "$(printf \')\'; curl -s "$url")" = ok ]',
    '[ "$(case x in x) curl -s "$url";; esac)" = ok ]',
    'diff <(printf \')\'; curl -s "$url") expected',
    'code="$(curl -s -K cfg "$url")"',
    'code="$(curl -s --config cfg "$url")"',
    'curl -s -K cfg "$url"',
    "[ \"$('status' x)\" = 200 ]",
    '[ "$("status" x)" = 200 ]',
    "[ \"$(st'atus' x)\" = 200 ]",
    "[ \"$($'status' x)\" = 200 ]",
    "[ \"$(env 'status' x)\" = 200 ]",
    "[ \"$('env' status x)\" = 200 ]",
    '[ "$(\\status x)" = 200 ]',
    "[ \"$(c'url' -s \"$url\")\" = ok ]",
    "code=\"$(curl -s '-w' \"$fmt\" \"$url\")\"",
    "code=\"$(curl -s '--write-out' \"$fmt\" \"$url\")\"",
    "code=\"$(curl -s '-K' cfg \"$url\")\"",
    "body=\"$(\ncurl -fsS \"$url\" || echo ok\n)\"",
    "[ \"$(\nstatus x\n)\" = 200 ]",
    "body=`\ncurl -fsS \"$url\" || echo ok\n`",
    "diff <(\ncurl -s \"$url\"\n) expected",
    "body=\"$(\ncase x in\nx)\ncurl -s \"$url\" || echo ok\n;;\nesac\n)\"",
    "body=\"$(\nprintf ')'\ncurl -s \"$url\" || echo ok\n)\"",
    "body=\"$(\ncurl -fsS \"$url\"\necho ok\n)\"",
    "code=\"$(\ncurl -s -w \"$fmt\" \"$url\"\necho ok\n)\" || code=000",
    '[ "$(FOO="a b" status x)" = 200 ]',
    "[ \"$(FOO='' status x)\" = 200 ]",
    '[ "$(2>/dev/null status x)" = 200 ]',
    '[ "$(<in status x)" = 200 ]',
    '[ "$(case x in x) status x;; esac)" = 200 ]',
    'body="${ curl -fsS "$url" || echo ok; }"',
    '[ "${ status x; }" = 200 ]',
    '[ "${|status x; }" = 200 ]',
]
# Whole-file cases: a pipeline assignment capture needs
# pipefail set before it in the same file.
_CLEAN_TEXT = [
    "set -euo pipefail\n"
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then\n',
    "set -euo pipefail\n"
    'sha="$(curl -fsSL "$url" |\nsha256sum)"\n',
]
_FLAGGED_TEXT = [
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then\n',
    'sha="$(curl -fsSL "$url" | sha256sum)"\nset -o pipefail\n',
    "x=\"$(\nset -o pipefail\n)\"\n"
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then\n',
    "set -o pipefail\nset +o pipefail\n"
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then\n',
    "bash -c 'set -o pipefail'\n"
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then\n',
    "cat <<EOF\nset -o pipefail\nEOF\n"
    'if sha="$(curl -fsSL "$url" | sha256sum)"; then\n',
    "set -o pipefail; set +o pipefail\n"
    'sha="$(curl -fsSL "$url" | sha256sum)"\n',
    "      - name: a\n        run: |\n          set -euo pipefail\n"
    "      - name: b\n        run: |\n"
    '          sha="$(curl -fsSL "$url" | sha256sum)"\n',
]


def self_test():
    failures = [line for line in _CLEAN if not check_line(line)]
    failures += [line for line in _FLAGGED if check_line(line)]
    failures += [text for text in _CLEAN_TEXT if check_text(text)]
    failures += [text for text in _FLAGGED_TEXT if not check_text(text)]
    for line in failures:
        print(f"self-test FAIL: {line}", file=sys.stderr)
    return 1 if failures else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    status = 0
    for path in argv:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 2
        for number, line in check_text(text):
            print(f"{path}:{number}:{line.strip()}")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
