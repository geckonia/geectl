# geectl CLI usage

The command reference for the geectl binary: one subcommand per
operation, grouped under a top-level noun (`remote`, `request`,
`branch`, `build`, `local-build`, `maintenance`, `service`, `gitea`, `pull-request`, `person`, `meta`, `changelog`, `prjconf`), plus `version`
and `config`, plus the twelve working-copy leaves (`checkout`, `checkout-pr`, `update`,
`status`, `diff`, `add`, `rm`, `addremove`, `commit`, `pull`,
`resolve`, `push`) that operate on the checkout in the current directory.
The reference below lists every command with what it does
and its key flags. The binary's `--help` is the source of
truth for the full text: run `geectl --help` or
`geectl <group> --help` for it.

## Invocation shape

```sh
geectl [--format json|text] [--debug] [--debug-body] [--live] [--instance <ALIAS>] <group> <command> [args] [flags]
```

Required coordinates are positionals where the leaf takes them; the build group orders them project, package, repository, arch. Branch and maintenance take coordinates as long flags. The exact order per leaf is in its `--help` output. Everything else is a named long flag. Group/leaf options take long flags only, apart from clap's built-in `-h`/`-V`, the four `-m` flags (`commit -m`, `request accept -m`, `pull-request merge -m`, `changelog generate -m`), and `local-build build -k`/`-p`. Each command has a single name.

`--format` selects the stdout payload: `json` (default — the format agents parse) or `text` (a human rendering of the same data). The same invocation produces the same bytes in every context. A persistent default comes from `GEECTL_FORMAT`, else the `format` key in the config file; `--format` wins over both. Agent invocations pass `--format json` explicitly.

`--debug` prints human-readable diagnostic lines on stderr (HTTP attempts, retries, library decisions); `GEECTL_DEBUG=1` enables it without the flag. `--debug-body` additionally prints request and response bodies (capped, redacted, header-free). Debug leaves stdout alone.

Mutations are dry-run by default: without `--live` only the plan is printed (on stderr as it is recorded, and in the payload as `dry_run: true` with a `plan`). Pass the global `--live` to perform the mutation.

`remote set-project-meta` in dry-run validates no repositories: it performs no fetch and reads every carried repository as pre-existing; `--live` validates only the repositories it changes.

`request file-delete` deletes a whole project only with `--whole-project`: omitting `--package` and `--repository` without it refuses.

Errors go to stderr in the selected format (JSON payload, or `error:` + `remediation:` lines in text mode) with the error kind's exit code. A parse error stays JSON.

Text renderings open with one header line echoing the query coordinates (`project: … package: … …`); tables follow as designed. Content commands (`remote cat`, `remote revision-patch`, `remote project-diff`, `remote diff-packages`, `build build-log`, `request diff`, `gitea branch-head`, `gitea raw-file`) render verbatim, opening with the content — the coordinates live in the JSON payload. Two renderings open with the content directly too: `remote list-projects` (the query names the instance only) and the request action texts (one-line outcome summaries; the plan is on stderr and in the payload).

### Credentials in dry-run

Credentials are stored per instance, named by an alias: the config
file names each instance once in an `[instances]` table mapping
alias to URL, and the credential variables use the alias uppercased:

```toml
[instances]
example = "https://api.opensuse.org"
local = "http://127.0.0.1:3001"
```

```sh
GEECTL_OBS_USERNAME_EXAMPLE=... GEECTL_OBS_PASSWORD_EXAMPLE=...
GEECTL_OBS_USERNAME_LOCAL=... GEECTL_OBS_PASSWORD_FILE_LOCAL=/run/secrets/local-password
GEECTL_OBS_APIKEY_EXAMPLE=...   # a token instead of the pair
```

A one-time migration from osc: `geectl config import-oscrc` reads `~/.config/osc/oscrc` once, on explicit request, and writes only the alias to apiurl mappings into `[instances]` — every section carrying a username, one named instance each; geectl never reads oscrc at runtime and never stores the password — set `GEECTL_OBS_PASSWORD_<ALIAS>` yourself. `--apiurl` imports just one section; `--alias` names the instance (only with `--apiurl` or a single importable section), defaulting to the section's `aliases` entry, else the apiurl host. Without `--oscrc` the file is `$XDG_CONFIG_HOME/osc/oscrc`, else `~/.config/osc/oscrc`, else the legacy `~/.oscrc`.

The plain `GEECTL_OBS_APIKEY` (or `..._APIKEY_FILE`) or
`GEECTL_OBS_USERNAME` / `GEECTL_OBS_PASSWORD` (or
`..._PASSWORD_FILE`) apply to the configured instance; a call to
another instance resolves the alias whose configured URL matches
it (same scheme, host, and effective port — `https://host` and
`https://host:443` resolve to one instance; `http://host:3000` and
`https://host:3000` resolve to two) and uses that alias's variables. A
call to another instance with zero configured credentials
fails naming what to set — the alias variables for a matching
alias, the `[instances]` entry to add otherwise — and
the configured instance's credentials stay with it.
`branch copy-package --to-api-url` resolves the target's
credentials this way.

`--instance <alias>` selects the OBS instance for one call: the
flagged alias's URL replaces the configured URL, ahead of the
`GEECTL_OBS_URL` environment variable and any working-copy state,
and credentials resolve only from the flagged alias's own variables.
A call with the flag and no credentials for that alias fails naming
the variables to set — unless nothing is configured for any scope at
all and the call would discard its credentials, in which case it
proceeds with none (see below). That is the absent case: a
half-configured pair for the alias is a configuration error at
resolution when no token is set for the alias, while resolution
for a URL returns none for absent
credentials — only an operation that needs them fails closed. The
Gitea host is unaffected, but the account
every Gitea call uses is selected the same way: with the flag, the
call authenticates with the flagged alias's
`GEECTL_GITEA_TOKEN_<ALIAS>` only.

The same rule applies to Gitea: `GEECTL_GITEA_TOKEN_<ALIAS>` (or
`GEECTL_GITEA_TOKEN_FILE_<ALIAS>`) for the instance named in
`[instances]`, e.g. `GEECTL_GITEA_TOKEN_LIVE` for an instance named
`live`; the plain `GEECTL_GITEA_TOKEN` (or
`GEECTL_GITEA_TOKEN_FILE`) applies to the configured Gitea URL only.

Credentials resolve once per call, from one environment snapshot.
A half-configured pair (username only, or password only) with no
token set for the same instance, or a malformed value — a malformed
Basic value only when no token is set — fails fast with a
configuration error before any work, in dry-run too — a dry
run previews a live run, so it fails on the credentials the
live run would fail on. A token takes precedence over a Basic
pair for the same instance: both set resolve to the token, and
a 401 on the token fails closed instead of falling back to the
password. Absent is not misconfigured: a call
that would discard its credentials — a dry-run plan for a
mutation that only plans, or a public read (one that runs
credential-free per docs/architecture.md) — skips the strict
resolve when nothing is configured for any scope at all and
proceeds with none. Any other read always resolves strictly, in
dry-run too: it executes immediately, so it needs its
credentials to run. When anything is configured anywhere,
the strict resolve runs: a missing credential for the flagged
alias fails closed naming the alias's variables. A live
mutation always resolves strictly. An operation that needs
credentials fails closed without them — a read, a live
mutation, `try-change-state` (which reads the request first),
`request accept`'s cleanup leg (which reads the request
first), a filing (which verifies the target's recorded devel
first — except an unflagged non-Factory dry-run without credentials,
which plans with a note instead (a flagged --instance with nothing configured fails closed), and a home/branch source
to a non-Factory target, which files without verification —
and, for a non-Factory target, the Factory record too, which
must name the target as the package's devel).
What needs credentials is a property of the
operation, not of the mode: the public reads (see
Credentials in `docs/architecture.md`) run credential-free,
and a dry-run plan step that needs credentials and has none
reports the skip in the plan payload, not only on the debug
channel. The same rule applies to the Gitea token: a
half-configured or malformed token fails fast in dry-run
too, while a missing token plans without one in dry-run (a
planning client, public reads only) and fails closed live.

### `.env` file

A `.env` file in the working directory supplies `GEECTL_*` variables
without exporting them, when the run opts in with `GEECTL_DOTENV=1` in
the real process environment: geectl loads it at startup and merges it into
the environment snapshot, with a real environment variable winning
over the same key in the file. Only `GEECTL_*` keys are honoured. A
key starting with `GEEC` that fails the `GEECTL_*` shape, or a
`GEECTL_*` key carrying anything outside ASCII letters, digits, or `_` after
the prefix, is a typo for a geectl variable and fails as a config
error. The syntax is minimal —
`KEY=value`, `#` comments, blank lines, an optional `export` prefix
followed by whitespace (a key glued to `export` is malformed), and optional single or double quotes — values stay literal, one line each. A line with no `=` is ignored unless it names a `GEECTL_*` key (or a near-miss typo for one). A duplicate key keeps
its last value, and quoted values are literal inside the quotes. The file must be a regular file, at most 64 KiB, and
readable only by its owner (`chmod 600`) on Unix — on non-Unix the
mode goes unchecked, and the opt-in is the guard there. A missing
file is fine, and so is a file with zero `GEECTL_*` keys,
whatever its mode or syntax — but an unreadable, malformed, or
group/other-readable file that carries `GEECTL_*` keys fails at
startup as a config error naming the file (and the line, for a
malformed line) only. `--version` and `--help` print and
exit before the file is loaded, so they ignore it. `--debug`
reports a `.env`
load; the values stay in the file. Values from the file report their
source as `environment` in `config show`. The load covers the working
directory's `.env` only.

## Top level

- `geectl remote` — OBS only. Remote reads and mutations: inspect what the distribution holds, and change it.
- `geectl request` — OBS only. Read and act on OBS submit requests, and file new ones.
- `geectl branch` — OBS only. Branch, copy, and link packages.
- `geectl build` — OBS only. Build-status commands: results, logs, histories, binaries, buildconfig.
- `geectl check` — OBS only. Pre-submit checks: the install-conflict file-list diff over built packages, and the Source:/Patch: cross-check against committed files.
- `geectl local-build` — Local builds in the podman build vertical: build a package, run its `_service` services, the precommit gate, `spec-cleaner`, wipe a build root, prune the cache, manage the daily periodic cleanup, enter the preserved build root, and read the log of the last local build.
- `geectl maintenance` — OBS only. Maintenance operations: maintained-instances listing and maintenance branching.
- `geectl service` — OBS only. Service reads and trigger: list a package's services, their run state, and trigger a server-side run.
- `geectl gitea` — Gitea operations: repository and branch reads and mutations on the configured instance.
- `geectl pull-request` — Read and act on pull requests: OBS submit requests and Gitea pull requests as one surface.
- `geectl person` — Search for a person: the OBS projects naming the login and the Gitea users matching the keyword, as one operation.
- `geectl meta` — Set the meta of an OBS project, an OBS package, or a Gitea repository as one operation: the target selects the backend.
- `geectl changelog` — Validate and generate `.changes` entries in a package directory, pre-file, and print the resolved entry author.
- `geectl prjconf` — OBS only. Read, validate and clean a project's prjconf.
- `geectl version` — Print version information as the result payload.
- `geectl config` — Inspect or initialise the config file.
- `geectl config show` — Show the effective config: endpoint URLs with their source, the changelog identity with its source (`config`, `env`, `obs`, `git`, `obs (unresolved)`, `env (unresolved)`, `obs (error)`, or `none`), and credential status (never a secret value). `--resolve-identity` resolves the OBS identity over the network too, like `changelog generate` does; without it the OBS level reports `obs (unresolved)` when the OBS account might still identify the author.
- `geectl config init` — Write the config template (endpoints only); refuses if the file already exists.
- `geectl config import-oscrc` — Import instance mappings from an oscrc file (one-time migration); dry-run is the default, `--live` writes the config.

## `remote` — inspection and mutations

- `geectl remote cat <PROJECT> <PACKAGE> <FILE>` — Print a source file to standard output; key flags: --rev <REV>
- `geectl remote download --output <OUTPUT> <PROJECT> <PACKAGE> <FILE>` — Download a source file to a local path; key flags: --rev <REV>
- `geectl remote list-files <PROJECT> <PACKAGE>` — List the files of a package; key flags: --rev <REV>, --include-deleted
- `geectl remote list-packages <PROJECT>` — List the packages of a project.
- `geectl remote list-projects` — List the top-level projects on the instance.
- `geectl remote list-staging-projects <PROJECT>` — List the staging projects of a workflow project; key flags: --no-requests, --no-status
- `geectl remote staging-project <PROJECT> <NAME>` — Show one staging project of a workflow project; key flags: --no-requests, --no-status
- `geectl remote package-log <PROJECT> <PACKAGE>` — Show the commit history of a package; key flags: --range <RANGE>, --limit <LIMIT>
- `geectl remote revision-patch <PROJECT> <PACKAGE> <REV>` — Show the per-file diff of one revision against the previous one.
- `geectl remote project-meta <PROJECT>` — Show a project's meta (title, description, persons, repositories).
- `geectl remote set-project-meta <PROJECT>` — Set a project's meta, field by field or whole from a file; key flags: --from-file <FROM_FILE>, --title <TITLE>, --description <DESCRIPTION>, --devel-project <DEVEL_PROJECT>, --add-person <ADD_PERSON>, --remove-person <REMOVE_PERSON>; not covered by the devel-project write guard: project-scoped, no package to resolve a devel mapping from
- `geectl remote package-meta <PROJECT> <PACKAGE>` — Show a package's meta (title, description, persons, devel project); reads the authenticated route when credentials are configured, the public route otherwise.
- `geectl remote set-package-meta <PROJECT> <PACKAGE>` — Set a package's meta, field by field or whole from a file; key flags: --from-file <FROM_FILE>, --title <TITLE>, --description <DESCRIPTION>, --devel-project <DEVEL_PROJECT>, --devel-package <DEVEL_PACKAGE>, --add-person <ADD_PERSON>, --remove-person <REMOVE_PERSON>, --force; with `GEECTL_GUARD_DEVEL_WRITES=1` refuses a devel-project target unless `--force`, exit 43
- `geectl remote update-package-meta-from-spec <PROJECT> <PACKAGE>` — Update a package's meta from its spec file; key flags: --spec <SPEC>, --force; with `GEECTL_GUARD_DEVEL_WRITES=1` refuses a devel-project target unless `--force`, exit 43
- `geectl remote search-packages [TERM]` — Search packages by name; key flags: --exact, --devel-project <DEVEL_PROJECT>
- `geectl remote devel-packages <DEVEL_PROJECT>` — List the packages a devel project develops, as Factory's devel mapping records them.
- `geectl remote search-projects <TERM>` — Search projects by name; key flags: --exact
- `geectl remote search-projects-by-person <USERID>` — Search projects by a person's login: every project whose meta names the login in a role.
- `geectl remote search-packages-by-person <USERID>` — Search packages by a person's login: every package whose meta names the login in a role.
- `geectl remote count-scmsync-projects <URL_PREFIX>` — Count the projects syncing from a git URL prefix.
- `geectl remote list-scmsync-projects <URL_PREFIX>` — List the projects syncing from a git URL prefix; key flags: --limit <LIMIT>, --offset <OFFSET>
- `geectl remote owners <PROJECT> <PACKAGE>` — Show the owners of a package (project/package scope); key flags: --verbose (the verbose form omits the role)
- `geectl remote owners-for-binary <BINARY>` — Show the owners of a binary package; key flags: --verbose
- `geectl remote owners-for-package <PACKAGE>` — Show the owners of a package by name alone, in the owner root projects; key flags: --verbose
- `geectl remote maintainers <PROJECT> <PACKAGE>` — Show the maintainers of a package.
- `geectl remote maintainers-union <PROJECT> <PACKAGE>` — Show the maintainers of a package from both indexes at once: the OBS owners filtered to role `maintainer`, and the git `_maintainership.json` entry for the package in the repo holding its maintainership (the project repo when the project syncs from one repo, else the package's own repo).
- `geectl remote whois [LOGIN]` — Show a user's full name, email, and account state (also available as `remote whoami`): any login is accepted, or the authenticated user with no login.
- `geectl remote group-members <GROUP>` — List the members of a group: the logins of its members, in server order. The membership read a consumer uses to prove the acting identity holds a group-asked review.
- `geectl remote link-target <PROJECT> <PACKAGE>` — Show the link target of a package, when it is a link.
- `geectl remote project-diff <OLD> <NEW>` — Diff two projects, package by package; key flags: --include <INCLUDE>, --exclude <EXCLUDE>, --annotate-requests
- `geectl remote diff-packages <OLD_PROJECT> <OLD_PACKAGE> <NEW_PROJECT> <NEW_PACKAGE>` — Diff two packages, file by file.
- `geectl remote devel-project <PACKAGE>` — Show the devel project and devel package of a package, when it has one; key flags: --target-project <TARGET_PROJECT>
- `geectl remote versions <PACKAGE>` — Show the package's version in every still-supported product. A macro `Version:` (such as `%{version}`) is reported literally: the leaf reads the spec text without expanding macros.
- `geectl remote repo-add --arch <ARCH> --path <PATH> <PROJECT> <NAME>` — Add a repository to a project; key flags: --disable-publish
- `geectl remote repo-remove <PROJECT> <NAME>` — Remove a repository from a project.
- `geectl remote upload-file --from <FROM> <PROJECT> <PACKAGE> <FILE>` — Upload a file into a package; key flags: --binary, --force; refuses a maintained-product target, exit 40; with `GEECTL_GUARD_DEVEL_WRITES=1` refuses a devel-project target unless `--force`, exit 43
- `geectl remote create-project --title <TITLE> --description <DESCRIPTION> <PROJECT>` — Create a project.
- `geectl remote create-package --title <TITLE> --description <DESCRIPTION> <PROJECT> <PACKAGE>` — Create a package; key flags: --scmsync <SCMSYNC>, --force
- `geectl remote create-token --operation <OPERATION>` — Create an operation-scoped trigger token for the authenticated user; key flags: --project <PROJECT>, --package <PACKAGE>, --description <DESCRIPTION>, --scm-token <TOKEN>; without --scm-token the SCM token comes from GEECTL_SCM_TOKEN (or GEECTL_SCM_TOKEN_FILE), which keeps it out of ps and shell history
- `geectl remote list-tokens` — List the authenticated user's operation-scoped tokens.
- `geectl remote delete-token <ID>` — Delete one of the authenticated user's operation-scoped tokens, by id.
- `geectl remote delete-package <PROJECT> <PACKAGE>` — Delete a package; key flags: --force, --comment <COMMENT>; not covered by the devel-project write guard
- `geectl remote delete-link <PROJECT> <PACKAGE>` — Delete a `_link` file from a package; not covered by the devel-project write guard.
- `geectl remote delete-file <PROJECT> <PACKAGE> <FILE>` — Delete a file from a package; key flags: --force; with `GEECTL_GUARD_DEVEL_WRITES=1` refuses a devel-project target unless `--force`, exit 43. The delete is not idempotent: deleting a file that is already gone is refused by the server (NotFound). The server records the delete with the fixed comment `removed <file>`; there is no `--comment` option, unlike `delete-package` — the asymmetry is intentional.
- `geectl remote delete-project <PROJECT>` — Delete a project; key flags: --recursive, --force, --comment <COMMENT>
- `geectl remote undelete-package <PROJECT> <PACKAGE>` — Restore a deleted package; key flags: --force; with `GEECTL_GUARD_DEVEL_WRITES=1` refuses a devel-project target unless `--force`, exit 43.
- `geectl remote undelete-project <PROJECT>` — Restore a deleted project; not covered by the devel-project write guard: project-scoped, no package to resolve a devel mapping from.
- `geectl remote aggregate-package <SOURCE_PROJECT> <SOURCE_PACKAGE> <TARGET_PROJECT> <TARGET_PACKAGE>` — Aggregate a package's binaries into another package; key flags: --repository-map <REPOSITORY_MAP>, --no-sources, --disable-publish
- `geectl remote release-package <PROJECT> <PACKAGE>` — Release a package's sources and binaries; key flags: --repository <REPOSITORY>, --arch <ARCH>, --target-project <TARGET_PROJECT>, --target-repository <TARGET_REPOSITORY>, --set-release <SET_RELEASE>, --no-delay
- `geectl remote release-project <PROJECT>` — Release a whole project's sources and binaries; key flags: --repository <REPOSITORY>, --arch <ARCH>, --target-project <TARGET_PROJECT>, --target-repository <TARGET_REPOSITORY>, --set-release <SET_RELEASE>, --no-delay
- `geectl remote lock <PROJECT> [PACKAGE]` — Lock a project or a package; key flags: --comment <COMMENT>
- `geectl remote unlock <PROJECT> [PACKAGE] --comment <COMMENT>` — Unlock a project or a package
- `geectl remote add-channels <PROJECT> [PACKAGE]` — Add the channels defined for a project or a package; key flags: --enable-all, --skip-disabled
- `geectl remote add-containers <PROJECT> <PACKAGE>` — Add the maintained containers for a package; key flags: --extend-package-names

## `request` — submit requests

- `geectl request show <ID>` — Show one submit request: source/target/message, reviews, history, and the source-staleness report (payload + text, with the refile command when a stale source has a refile path).
- `geectl request log <ID>` — Show one submit request's history: creation, then each state change.
- `geectl request search` — List the submit requests matching the filters: a typed search; key flags: --creator <CREATOR>, --reviewer <REVIEWER>, --state <STATE>, --project <PROJECT>, --package <PACKAGE>, --type <TYPES>, --since <SINCE>, --limit <LIMIT>
- `geectl request list` — Deprecated: use `request search`. List submit requests: the same search, with the states still awaiting action (new, review) as the default; key flags: --project <PROJECT>, --package <PACKAGE>, --state <STATE>, --since <SINCE>, --limit <LIMIT>
- `geectl request forward-check [PACKAGES]` — Check whether a devel package's current sources are already on their way to openSUSE:Factory, and who may forward them: one verdict per package, from the open forwards, the Factory copy and the maintainer roles. A forward is filed only on DUE, or on MINE-DECLINED once the decline is fixed; key flags: --mine, --batch <BATCH>, --since <SINCE>, --user <USER>
- `geectl request diff <ID>` — Show the diff of a submit request: the unified diff, or the request XML with the diff injected with `--xml` (the OBS-only escape hatch); key flags: --xml
- `geectl request list-comments <ID>` — List the comments on a submit request, in id order; a comment on a diff carries its target, file, and line.
- `geectl request accept <ID>` — Accept a submit request, with a comment as the message left with the accept. An accepted request is forwarded to its link parent unless `--no-forward` is given; a target without a link forwards to openSUSE:Factory when the Factory package records it as its devel; a refused forward is reported and the accepted request stands, with the work staying queued in the devel project; key flags: --comment <COMMENT>, --force, --forward-message <FORWARD_MESSAGE>, --no-forward, --allow-missing-factory-dep <DEP> (allows a dep missing from Factory on the forward)
- `geectl request decline <ID>` — Decline a submit request, with a comment as the reason; key flags: --comment <COMMENT>
- `geectl request revoke <ID>` — Revoke (withdraw) a submit request, with a comment as the reason; key flags: --comment <COMMENT>
- `geectl request change-state <ID> <STATE>` — Change a submit request's state to one of new/review/accepted/declined/revoked; key flags: --comment <COMMENT>, --force
- `geectl request try-change-state <ID> <STATE>` — Best-effort state change: try it, and report whether it happened; a dry-run reads the request first, so it needs credentials; key flags: --comment <COMMENT>, --force
- `geectl request add-review --comment <COMMENT> <ID>` — Ask a user, group, project, or package to review a submit request; key flags: --user <USER>, --group <GROUP>, --project <PROJECT>, --package <PACKAGE>
- `geectl request change-review-state <ID> <STATE>` — Change the state of one review on a submit request: accept it, decline it, or reopen it to new; key flags: --user <USER>, --group <GROUP>, --project <PROJECT>, --package <PACKAGE>, --comment <COMMENT>
- `geectl request add-comment --comment <COMMENT> <ID>` — Comment on a submit request, optionally as a reply to another comment; a new comment cannot be anchored to a diff position — reply to the existing diff comment instead; key flags: --parent <PARENT>
- `geectl request file --source-project <SOURCE_PROJECT> --source-package <SOURCE_PACKAGE> --description <DESCRIPTION> --changes-entry <CHANGES_ENTRY>` — File a submit request: source package to a devel project, superseding the open submit requests for its hop — the same source and target — from the same user; live, a git-backed source is verified current before filing (refuses a stale or not-yet-synced source, or a scmsync URL on another Gitea host; no Gitea token means the check is off); live, refuses when the filed Version is older than the target's (rpm comparison) — a dry-run plan still prints 'would file'; live, also refuses when the filed or the target Version carries a macro, when either spec carries no `Version:`, or when several specs exist with none named after the package — with no spec or an absent package on either side the guard is skipped and filing proceeds; on a filing to openSUSE:Factory, a new hard dependency must exist in Factory (refuses a missing one; --allow-missing-factory-dep <DEP> allows one by name; a `Requires:` line may carry several deps (comma- or space-separated); a package shipping several specs has their `Requires:` unioned; a bare soname (`libfoo.so.1`) is exempt like any other capability; deps inside `%if` blocks are checked as if the condition held (conditions are not evaluated); a dep the source spec itself `Provides:` is exempt); key flags: --target-project <TARGET_PROJECT>, --target-package <TARGET_PACKAGE>, --cve <CVE>, --without-cleanup; omit --target-project to resolve the recorded devel project and package of the source in openSUSE:Factory, omit --target-package to default to the source package; the record is read for the target package — the explicit one when given, else the source package; cleanup applies to home sources only, so a non-home source needs --without-cleanup; refuses a scmsync-fed target, exit 42
- `geectl request refile --source-project <SOURCE_PROJECT> --source-package <SOURCE_PACKAGE> --description <DESCRIPTION> --changes-entry <CHANGES_ENTRY> --supersede <SUPERSEDE>` — File a submit request and supersede an old one with it, plus every other open submit request for the same hop from the same user: the new request is filed first, and only then is each open one superseded pointing at it; live, a git-backed source is verified current before filing (refuses a stale or not-yet-synced source, or a scmsync URL on another Gitea host; no Gitea token means the check is off); live, refuses when the filed Version is older than the target's (rpm comparison) — a dry-run plan still prints 'would file'; live, also refuses when the filed or the target Version carries a macro, when either spec carries no `Version:`, or when several specs exist with none named after the package — with no spec or an absent package on either side the guard is skipped and filing proceeds; on a filing to openSUSE:Factory, a new hard dependency must exist in Factory (refuses a missing one; --allow-missing-factory-dep <DEP> allows one by name; a `Requires:` line may carry several deps (comma- or space-separated); a package shipping several specs has their `Requires:` unioned; a bare soname (`libfoo.so.1`) is exempt like any other capability; deps inside `%if` blocks are checked as if the condition held (conditions are not evaluated); a dep the source spec itself `Provides:` is exempt); key flags: --target-project <TARGET_PROJECT>, --target-package <TARGET_PACKAGE>, --cve <CVE>, --without-cleanup; omit --target-project to resolve the recorded devel project and package of the source in openSUSE:Factory, omit --target-package to default to the source package; the record is read for the target package — the explicit one when given, else the source package; cleanup applies to home sources only, so a non-home source needs --without-cleanup; refuses a scmsync-fed target, exit 42
