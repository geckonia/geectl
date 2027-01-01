# Architecture

The [functional requirements](functional-requirements.md) map agent outcomes to
operations and tests. The [design matrices](axiomatic-design.md) map those
requirements to implementation decisions and identify coupled parameters.

## Crate shape: lib + bins

geectl is one crate with a library and two binaries:

`src/lib.rs` — the library. The binary is a thin CLI over it, so tools can link the same logic instead of shelling out to the binary. The library is the core; the binary is one consumer of it.
`src/main.rs` — the binary entry: a thin shell that runs the library dispatch (`geectl::run_cli`) on a thread with an explicit stack. Argument parsing (clap), command dispatch, rendering, and the one exit path live in the library's CLI layer (`cli_dispatch`), internal to the crate; stdout carries only the result payload.
`src/bin/geectl-gen.rs` — the feature-gated generator for the checked-in man pages and shell completions (`man/`, `completions/`); built only with `--features gen`, never linked into the shipped binary. Regenerate with `cargo run --features gen --bin geectl-gen`; the assets-drift step in the `test` CI job fails when the committed assets differ from a fresh regeneration.

The library modules:

| Module | Contents |
| ------ | -------- |
| `auth` | The credential types and resolution (see below). |
| `branch_marker` | The branch marker line a git-backed branch writes into its test project's description, and its parse. |
| `changelog` | The `.changes` validation/generation layer. |
| `checkout_record` | The checkout record: the `geectl.*` git config keys that make a directory a working copy, and the read path over them. |
| `cli` | The clap CLI definition: the argument types for every command group. |
| `cli_arms` | The OBS/Gitea arm builders shared by the `pull-request` and `person` commands. |
| `cli_branch` | `branch` — the branch/copy/link command group. |
| `cli_build` | `build` commands: the CLI surface for the build-status library batch. |
| `cli_changelog` | `changelog` CLI commands (`geectl changelog ...`). |
| `cli_check` | Pre-submit checks: the install-conflict file-list diff over built packages, and the `Source:`/`Patch:` cross-check against committed files. |
| `cli_dispatch` | The binary dispatch, internal to the crate: parse, resolve format/debug/config, run one command (or the osc shim's translated steps), and render the single output/error exit path. The shipped binary enters through `geectl::run_cli`; the asset generator through `geectl::cli_command`, the one deliberate clap-typed entry. |
| `cli_gitea` | `gitea` — the Gitea command group: repository and branch reads plus the repo mutations. |
| `cli_local_build` | `local-build` — the podman build vertical's command group. |
| `cli_maintenance` | `maintenance` — the maintenance command group: the maintained-instances listing, maintenance branching, and maintenance submission. |
| `cli_meta` | `meta` — the unified meta-write command group. |
| `cli_person` | Person lookups (`geectl person search`, `geectl person memberships`). |
| `cli_prjconf` | `prjconf` — the project-config command group: read, validate and clean a project's prjconf. |
| `cli_pull_request` | `pull-request` — the unified pull-request command group: read OBS submit requests and Gitea pull requests as one surface. |
| `cli_remote` | Remote CLI commands (`geectl remote ...`). |
| `cli_request` | `request` command group: read and act on OBS submit requests, and file new ones. |
| `cli_service` | `service` — the service command group: a package's source services, their last run state, and the server-side trigger. |
| `cli_working_copy` | Working-copy CLI leaves (`geectl checkout`, `checkout-pr`, `update`, `status`, `diff`, `add`, `rm`, `addremove`, `commit`, `pull`, `resolve`, `push`, `adopt`). |
| `config` | The XDG config file (endpoint URLs, output-format default, named instances, local-build tunables) and the secure-write primitive. |
| `debug` | The debug channel (one coherent `--debug` stream on stderr). |
| `download` | Safe destinations for server-reported download names. |
| `error` | The centralized error store (see below). |
| `gitea` | The Gitea operations (repo/branch reads and mutations, fork, repo create/delete). |
| `http` | The HTTP client trait with a bounded timeout, plus a ureq implementation. |
| `local_build` | The local-build vertical: one podman build for quick debug. |
| `membership` | Memberships by person: the OBS projects and packages and the Gitea repositories naming a login, each with the login's roles. |
| `meta` | `meta` — the unified meta write: one operation for both backends. |
| `metrics` | The observability counters (process-wide atomic HTTP/cache totals, one snapshot). |
| `obs` | The OBS operations (devel lookup, open-SR check, SR filing, superseding, branch cleanup, request read/act — see below). |
| `obs_name` | The OBS project/package name rule. |
| `osc_shim` | The `osc` compatibility shim: a compact translation of the daily-driver osc surface into geectl calls. |
| `oscrc` | One-time import of the osc instance mapping from an oscrc file. |
| `output` | `CommandOutput`: a leaf command's JSON payload, the text rendering of the same data, and the outcome exit code, carried as one crate-internal type so a payload and its rendering cannot be separated or re-paired. |
| `path_encoding` | One percent-encoding for names that become path segments. |
| `periodic` | `periodic` — the daily periodic cache cleanup: the scheduler entries that run `local-build prune --apply` once a day. |
| `person` | A person search across both backends: the OBS person-match and the Gitea user search. |
| `pull_request` | Unified pull requests: one interface for an OBS submit request and a Gitea pull request. |
| `pull_request_handle` | The pull-request handle vocabulary: the backend-neutral handle, the unified status, the endpoint shape, and the filed-provenance record, plus the update-target read shape. |
| `rpm` | Reading built RPMs: the RPM header format, and the soname audit. |
| `url` | The single URL builder (one encoder per context). |
| `working_copy` | The git working copy: checkout, update, status, diff, add, rm, addremove, commit, pull, and resolve over one OBS package or one git-backed package. |
| `xml` | Minimal XML document editing for the small documents rewritten in place (`_meta`, `_link`). |
| `git_runner` | The shared `git` runner: fixed flags, scrubbed environment, spawn-error mapping, pipe draining, timeout, and failure classification for every local `git` call. |
| `plan` | Shared plan-text helpers every leaf and CLI result line reuses. |
| `text` | Mixed-encoding text decoding — valid UTF-8 with legacy-encoded runs, transcoded. |


## CLI topology

The CLI is one operation surface over OBS and Gitea, with no
primary/secondary split — but the nouns are not symmetric, and
that is the design, not an accident:

- The generic nouns are OBS operations: `remote`, `request`,
  `branch`, `build`, `service`, `maintenance`, `prjconf`. They
  speak OBS only; top-level help says so on each group.
- `gitea` is the one backend-named group: the Gitea operations
  (repo/branch reads and mutations, fork, repo create/delete).
- `pull-request`, `person`, and `meta` are the unified groups:
  one leaf over both backends, with the handle (`obs:<id>` /
  `gitea:<owner>/<repo>#<number>`) or the target
  (`--project`/`--package` vs `--repo`) selecting the backend.
- `local-build` and `changelog` are backend-neutral local
  operations. The working-copy leaves (`checkout`, `update`,
  `status`, `diff`, `add`, `rm`, `addremove`, `commit`, `pull`,
  `resolve`) operate on the checkout in the current directory;
  their coordinates are the OBS project/package names even for
  a git-backed checkout, because the OBS identity names the
  package on either backend.

The paired leaves keep their per-backend names, except the
identity read: `remote whois` and `gitea whoami` answer the
same question from opposite sides (who is this login / who
owns this token), so each carries the other's name as an alias
(`remote whoami`, `gitea whois`). The alias is not symmetric
in scope: `remote whois` accepts any login (and reads the
authenticated user with no login), while `gitea whoami` answers
only for the token owner. The other pairs keep their
names: `remote list-packages` vs `gitea repo-list`,
`remote create-package` vs `gitea repo-create`,
`remote search-packages` vs `gitea repo-search`, and
`remote maintainers` vs `gitea maintainers` read different
things (an OBS project listing vs a Gitea repo listing;
`gitea maintainers` reads the repo's `_maintainership.json`),
so a shared name would hide the difference.

## Pull-request handles

The unified pull-request surface addresses a pull request
with one text form, and the prefix is the scheme — not a
convention: `obs:<id>` for an OBS submit request,
`gitea:<owner>/<repo>#<number>` for a Gitea pull request.
`PullRequestRef` parses it (`Display`/`FromStr` round-trip)
and carries the backend as the variant, never as a string the
consumer parses; a bare id or any other form is an invalid
input naming the handle. The search leaves scope with
`--backend obs|gitea` instead of a handle: with no
`--backend` both arms run, OBS first then Gitea, and the
reference column of the search table prints the handle in
this form. Errors name the backend the handle selected.

## The error store (`src/error.rs`)

Every error geectl can produce is defined in one place: `ErrorKind`, with
a stable code, a human message, a remediation, and an exit code per kind.
`GeectlError` is a kind plus the context of the instance (what resource,
what request) — the kind is the match key. An instance may also carry its
own remediation, attached with `with_remediation` (`with_remediation_opt`
for the `Option` form) and kept across re-wraps by `with_context`: a
refusal that names the exact command that unblocks it, for example.
The override replaces the kind's generic remediation in both renderings:
`remediation()` returns the instance's when one is set, else the kind's,
so JSON carries one `remediation` field and text prints one `remediation:`
line — one authoritative hint, never the generic alongside the override.

Rules:

There is exactly one exit path: the binary maps the error kind to its exit code.
The error payload is stable JSON: `{"error": {"code": ..., "message": ..., "remediation": ..., "context": ...}}`. `context` is omitted when empty. Structured outcome fields render only when set: `status` (the HTTP status that produced the error), `retry_after_seconds` (the response's `Retry-After`, rounded up) or `retry_after_unusable` (header present but unreadable), and `may_have_applied` / `creation_proven` / `definitively_not_applied` (whether a failed mutation landed) — an agent deciding whether to retry reads them as data instead of parsing the context string.
The error path has its own test: every kind renders to JSON and to Display, panic-free.
The server's error body is parsed with the same hardened XML parser as everything else; if it does not parse, the raw status plus a truncated body excerpt are reported as data.

## The URL builder (`src/url.rs`)

There is exactly one place that builds URLs, and one encoder per context: the request-URL builder (`build_url`), the bare-authority check, and the repo-URL normaliser live here too, so the OBS and Gitea clients build their URLs through them, never inline.
Path segments are encoded with an empty safe set except `:` (the OBS `project:package` separator). `/` is always encoded, and segments pass through exactly — a segment containing `/` becomes one encoded element (`%2F`).
Query values use the query encoder, where `+` is encoded (`%2B`) because a query string decodes `+` as a space.
Query pairs go through the encoder.

Encoding is a property of the builder.

## The HTTP client (`src/http.rs`)

Every request carries a bounded connect timeout (default 10s) and a bounded read timeout (default 30s), unconditional on library version. The timeout values are documented defaults, overridable by explicit config. The event stream is the exception: it reads with a 90 s per-read timeout and no global deadline — a server-sent event feed idles between events — and the caller waits at most the open timeout for the stream to answer.
Retry policy, as a single documented constant: only idempotent methods are retried (GET, HEAD, PUT), on retryable HTTP response statuses (408, 429, and 5xx), up to 3 times with doubling backoff. Those statuses are not the only retry triggers: transport failures also retry. A timeout before any response arrives retries for a download and for PUT; a timeout while reading the response body retries only for a download — a PUT's response-body read failure is terminal, as is a timeout on a GET read into memory. An HTTP 408 response is a retryable response status, not a request timeout — the server answered, so it retries as a response status, while a request timeout means the client gave up before any response arrived. At the transport layer, POST, PATCH, and DELETE are never retried — no idempotency-key mechanism exists — and each runs as a single attempt. A caller may still reissue a mutation as a new attempt after reading back state: OBS `change_state` reads back state before reissuing its POST, and skips the POST when read-back confirms the target state; when read-back fails and the outcome is unknown, it may reissue within the retry budget — unless the POST and the read-back both fail with a network error (`NetworkError`), which fails fast instead. A timeout on either leg does not meet that guard; a POST timeout followed by read-back confirming the target state returns success without another POST, and an inconclusive read-back can lead to another POST only if the budget check passes. The 500 ms delay must fit strictly within the remaining 60 s retry budget, and the deadline is checked again on wake. An in-flight POST and its read-back can finish after the deadline. `post_json` (JSON body, `Content-Type: application/json`) returns every non-2xx status immediately on first attempt. Non-idempotent mutations (POST, PATCH, DELETE) never retry at the transport; PUT retries under the idempotent policy above. Two other calls retry beyond that policy, on a not-found the generic retry would not touch: the registration PUT (`put_with_registration_retry`, which retries a not-found while its budget lasts because the server answers before its backend registers a just-created parent) and the product-visibility re-read (`ensure_product_visible`, one authenticated meta read deciding whether the product is visible to this caller, so a hidden product reads as present instead of reading as absent).
Non-2xx statuses are converted to a `GeectlError` at this layer, before any caller sees the body. 404 maps to `NotFound`, 401/403/407 to `AuthFailed`, 408 maps to `Timeout`, 409 maps to `AlreadyExists`, 410 maps to `NotFound`, 429 maps to `RateLimited`, other 4xx map to `InvalidInput`, 5xx map to `ServerError`, and anything else maps to `ServerError`. The mapping names the error kind only: whether the request retries on that status is the retry policy above, so a POST that answers 408, 429, or 5xx fails at once with that kind instead of retrying. One body-driven exception: a 403 whose body carries the search result-limit marker (`code="search_results_exceed_configured_limit"`) maps to `ResultLimitExceeded`, not `AuthFailed` — the caller narrows the search instead of checking credentials. The event feed is the exception: it maps 429 to `RateLimited` and every other non-2xx status to `ServerError` - it does not share the status table above. Automatic redirects are disabled for ordinary requests: a 3xx is a `Redirect` error naming the `Location` when the response carries one, and the `Authorization` header is never forwarded to a redirect target. The event feed does not share this rule: it maps every non-2xx status except 429 to `ServerError`, so a 3xx on the feed is a `ServerError`, not a `Redirect`. Mirror downloads are the exception — they follow at most 5 same-scheme redirects to the backing store, single-shot with no retries, and never send credentials past the first hop. An OBS request search the server refuses for exceeding its configured result limit is re-read page by page (`limit` and `offset`, 1000 rows a page, at most 100 pages without a caller-set limit); past the cap it fails as `SearchTooBroad`, naming the match to narrow.
Auth refresh happens before the body is consumed, or the body is buffered and replayable by construction. A retry after 401 proceeds only when the body is byte-identical. A Basic- or Signature-authenticated response's session cookie is stored on the client, keyed by origin and login (`src/session_cookie.rs`), and sent instead of the `Authorization` header on the next request to that origin for that login; a 401 on a cookie-authenticated request drops the cookie and retries once with the credential, on every method. A Signature credential answers the server's 401 `WWW-Authenticate: Signature` challenge by signing it and retrying once, on every method; the challenge realm is remembered per origin and login, so later requests sign proactively, a 401 on a proactively signed request is answered once from the fresh challenge, and a second 401 fails closed. Persisting the cookie across processes is opt-in (`GEECTL_OBS_SESSION_COOKIE=1`, a 0600 file per origin and login under `$XDG_STATE_HOME/geectl/session-cookies/`); unauthenticated and Bearer token requests never send or store it.
A credential rejected with 401 trips a per-credential,
per-origin circuit breaker (`src/auth_breaker.rs`), persisted
for one hour as a 0600 file under
`$XDG_STATE_HOME/geectl/auth-breaker/` named by a salted
fingerprint of the credential — no credential value is
stored — and later requests carrying it are refused locally.
A changed credential probes at once, cooldown expiry probes
once, and a 2xx clears the trip; a 403, a proxy 407, a
cookie-authenticated 401, and the unsigned first attempt of a
Signature credential never trip it, a cookie-authenticated
2xx proves the session for that login, and a credential
that already proved itself in the process does not persist a
trip on a resource-specific 401 (consecutive 401s are still
bounded in-process; the designated recovery requests — the
warm listing after an unfetched binary refuses its download
and the warmed download completing it — run past that bound,
never past a trip, and a recovery
request rejected past the bound stops further recovery
requests until the next proven success).

## Auth (`src/auth.rs`, `src/http.rs`)

OBS credentials — an API token (Bearer), a username/password
pair (Basic), or a username + SSH key (Signature) — come from
`EnvObsAuth` (per-URL, via `credentials_for_url`): the matching
instance alias's variables (`GEECTL_OBS_APIKEY[_FILE]_<ALIAS>` or
`GEECTL_OBS_USERNAME_<ALIAS>` and friends), else the plain
`GEECTL_OBS_APIKEY` or `GEECTL_OBS_APIKEY_FILE`,
`GEECTL_OBS_USERNAME` + `GEECTL_OBS_PASSWORD` or
`GEECTL_OBS_PASSWORD_FILE`, or `GEECTL_OBS_USERNAME` +
`GEECTL_OBS_SSH_KEY` when the URL is the configured default.
SSH Signature is the preferred form, including against
api.opensuse.org: there the public key registers in SUSE ID
(id.suse.com, Settings → Credentials → Keys), not on the OBS
profile, and the server then challenges `Signature`.
api.opensuse.org rejects Bearer (OBS tokens are trigger-scoped
only); Bearer serves instances supporting it, and Basic is a
fallback only, refused for api.opensuse.org which rejects
password auth. OBS login takes a username and SSH key
(preferred), or a username and password as a fallback; a token
login against api.opensuse.org fails with a 401 (upstream
https://github.com/openSUSE/open-build-service/issues/20322). Gitea Bearer token credentials come from
`EnvGiteaAuth` the same way (per-URL, via `credentials_for_url`):
the matching alias's variables (`GEECTL_GITEA_TOKEN_<ALIAS>`),
else the plain `GEECTL_GITEA_TOKEN` or
`GEECTL_GITEA_TOKEN_FILE` when the URL is the configured default.
When an alias matches but its variables are unset and the URL is
also the default, the plain variables apply. The default's
credentials apply only to the default instance. Credentials are otherwise
resolved by providers implementing the `AuthProvider` trait
(`src/auth.rs`): `EnvGiteaAuth` (the plain single-URL path) and
`GiteaSshKey` (the SSH private key from `GEECTL_GITEA_SSH_KEY`).
Unconfigured resolves to `Credentials::None`; a half-configured
pair with no token set for the same instance, both secret sources
set, or a malformed value is a `ConfigError`
naming the source. A malformed lower-precedence credential is
ignored when a higher-precedence one is set for the same
instance: a malformed token under an SSH key, and a malformed
Basic pair under a token. An SSH key takes precedence over a
token and a Basic pair for the same instance, and a token over
a Basic pair: both set resolve to the higher-precedence
credential, except a password source beside an SSH key, which
is refused outright. A 401 on it fails
closed — the client never falls back to the next credential —
and a token is never printed or logged. The Gitea SSH key must
be a PEM private key in a file mode 0600 or stricter (unix); an
OBS SSH key is a private key file under the same mode rule, a
public key file whose private half an ssh-agent holds, or a
`SHA256:` fingerprint naming an agent-held key. A `*_FILE`
secret file is refused at a looser mode the same way. Child
processes are spawned through `crate::env::command`, which removes
the credential variables from the child environment; the git
runner also resets credential helpers and disables askpass.

The HTTP client (`src/http.rs`) applies the credentials per request:
Basic and Bearer as an `Authorization` header, Signature by
signing the server's challenge with OpenSSH `ssh-keygen`
(`src/signature_auth.rs`) — the same signer osc uses, covering
private key files, public key files with an agent-held private
half, and agent-held keys named by fingerprint. HTTP requests
carry Basic, Bearer, or Signature credentials only. Credentials
travel over `https://`, or to a loopback host (for tests with
fixture credentials).

Rules that hold:

Credentials come from environment variables or mounted secret files.
Credentials live outside config files. A credential-shaped value in a config file is a startup error.
Logs exclude secret values. Any file that can contain a credential is created with mode 0600 from the first byte.
TLS verification is always on.

## OBS operations (`src/obs/`)

The library surface a tool uses to move a package update through the
distribution: `ObsClient` (devel-project lookup, devel version, open
submit-request check, filing, superseding, branch cleanup, branching, copying, linking, repairing
links, link revisions, converting links to branches and detaching them, deleting and restoring
packages and projects, aggregating binaries, releasing, branch-project and branch-package creation,
package creation plain or git-backed, file upload, build status, maintenance incident / change-devel
/ delete filing, maintained-instance listing, maintenance branching, the remote reads listed below,
and reading and acting on
requests), `SrPayload`
(the validated submit-request payload), `SrFiling` (the only filing
path, dry-run by default; `refile` is the file-then-supersede flow),
`DryRun` (the would-do guard), and `CveId` (CVE id parsing plus the
changelog-names-CVE rule). `MaintenanceIncidentPayload`,
`ChangeDevelPayload`, and `DeletePayload` are the validated
maintenance-request payloads; `SrFiling` files them the same way it
files a submit request.
Request reading and acting is the typed `Request` model
(`RequestAction`, `RequestState`, `ReviewState`, `RequestReview`,
`RequestHistory`, `RequestComment`) with its parser and serializer,
`RequestSearch` (the search builder over the server's `match=`
expression), and `ReviewTarget` (who a review is asked of).

Behaviour rules (from the openSUSE packaging guide):

A submit request targets the DEVEL project, or Factory from the recorded devel project and package — or, when the target records no devel project at all, from a known devel project of Factory (a value in the Factory devel-packages mapping, or the Factory `OSRT:Config` `devel-whitelist`, unless that config turns `devel-project-enforce` off), with the output naming the change-devel command that records the source as the devel; a source that is not a known devel project refuses. A source project filed to a check_source-reviewed target (Factory and its ports, Leap, Backports, SLE) must carry the target config's `required-source-maintainer` group as an explicit maintainer (Factory defaults to `factory-maintainers`; other targets only when their own config names a group). Every target is verified live at filing against the target package meta: the source must be the recorded devel when one is recorded, and a recorded devel naming another project or package refuses the filing. A non-Factory target is also verified live at filing against the Factory package meta: the Factory record must name the target as the package's devel when it records one, and a record naming another project or package refuses the filing, naming the change-devel command that records the target as the devel; with no record the filing proceeds and the output names that command. A home/branch source filing to a non-Factory target is never the recorded devel, so it files without verification; a dry-run without credentials fails closed (exit 51), like a live filing. A flagged --instance with nothing configured fails closed (exit 51). A 404 on the target package read probes the target project: an unknown project refuses, a missing package proceeds as a first submission.
A live filing from a git-backed source verifies the source is current first: the OBS side must carry the git head, read once from the source `_scmsync.obsinfo` against the Gitea branch head. A stale source, a missing obsinfo, or an obsinfo with no `commit:` refuses the filing, naming both SHAs and the remedy (wait for the git→OBS sync and retry); a scmsync URL on another Gitea host refuses too. The check is live-only — a dry-run plan still prints "would file" — and off with no Gitea token configured, in which case the filing proceeds exactly as before and the skip is the filing's freshness outcome, recorded on the debug channel too. The expected head resolves lazily, through the resolver the CLI wires, after the source is found git-backed (meta `<scmsync>` or `_scmsync.obsinfo` fallback), so a malformed `gitea_url`/instance config fails only a git-backed filing, never an OBS-native one.
Regular flow: Home -> devel -> Factory -> updates. Devel projects have maintainers and owners, and they are allowed to skip the home step: Devel -> Factory -> updates. That is the legitimate path — the devel project's maintainers and owners work in devel directly and submit straight to Factory. The develprj check exists because only the devel project may submit to Factory when one is recorded; with none recorded only a known devel project may submit, and the output names the change-devel fix.
Filing supersedes the open submit requests for the payload's hop — the same source and target — from the authenticated user. `SrFiling::file` files the new request first, then supersedes each open one for that hop with it; the supersede is unconditional within the hop — a second filing at the same head files and supersedes again. An open request for the same package from another source, or aimed at another target, stays open. The filing POST pins `source_rev` (`addrevision=1`), so the request freezes the exact source it was filed against and the server refuses to file when the source is broken; forwards file through the same POST. Every submit and forward runs a post-create sweep after the create: the sweep re-reads the open submit requests for the hop once and supersedes any older own one the pre-create read did not see, so the newer filing wins. A foreign duplicate found by the sweep turns the filed request into an error exit naming the new id first, in the stable `filed <kind> <id>:` form (`FiledForeignDuplicate`, exit 47) — the request stands, so the caller must not retry the filing. The open-request check is also available on its own as `ObsClient::has_open_sr`.
The SR description follows the guide's message format: one headline of at most 160 characters, then `- ` lines for staging, needs, and rebuilds. The library validates the description lengths (see `SrPayload`).
A security fix's `.changes` entry must name every CVE it fixes. When the caller supplies CVE ids, `SrPayload::new` requires a `.changes` entry naming each of them.
A lookup that errors (transport, auth, unexpected response) returns an error. Only a successful response that carries no result reads as "none" / "false".

The full lifecycle is file -> supersede -> delete branch, and the
branch dies by default: every payload from a home source carries
`opt_sourceupdate="cleanup"`, so the new branch is deleted when its
request is accepted. `SrFiling::refile` files the new request first
and only then supersedes the old one with it, so `superseded_by`
always names a request that exists. The refile supersedes only open requests for the payload's hop, and the named old request must itself be an open submit request for the same target — a refile over a request aimed at another target, or a closed request, is refused before anything is filed; the source may differ, so a refile from a re-branched source supersedes the old request for the same target. Branch deletion
(`ObsClient::delete_package`) is a separate explicit call for the
old branch — accept skips a superseded request, so
server-side cleanup skips it — and the delete runs only when no
request in `new`, `review`, or `declined` state involves the
package as a submit source or target.

The supersede and delete semantics follow the OBS API server code.
Where osc and the API disagree, the API wins:

`superseded_by` is required by the server; the library always sends it.
Superseding applies to `new`, `review`, and `declined` states only. The library leaves the old request's state to the server; its 403 is surfaced as-is.
The file-first ordering in `refile` makes the link real: the server takes `superseded_by` at face value.
A package delete on the API revokes open requests as source and declines them as target. The library blocks the delete instead, naming the blocking requests. `force` overrides the guard, forwarded as `force=1`, which also overrides the server's weak-dependency guard (refuse when other packages use this one as their devel package) — osc's `force` semantics.
If superseding fails after the new request is filed, `refile` returns an error naming the new id.

Branch cleanup is the default for a home source: every payload from
one carries `opt_sourceupdate="cleanup"`, so OBS
deletes the source branch when the request is accepted — and the
source project with it, when that was its last package and it is a
`home:<user>` subproject. Cleanup applies to home projects only: a
payload from any other source is refused cleanup, and must opt out
with `SrPayload::without_cleanup`, which omits the `<options>`
element: with no value given the server keeps the source, so no
options element means the filing needs no
source-package maintainership — an explicit
`<sourceupdate>update</sourceupdate>` 403s for a filer who does
not maintain the source package. The omission is scoped: when the
source is the filer's branch project for the target
(`home:<login>:branches:<target>`), the server backfills `cleanup`
for an omitted value on create
(`BsRequestAction#cleanup_sourceupdate`, run whenever
`global_write_through` is set — the production default), which
would delete the branch on accept; the library therefore sends the
explicit `update` from such a source instead, which is safe there
because the filer maintains their own branch. The packaging guide requires cleanup
for filings from a `home:` subproject; pr-guard requires it. The accepted values are `update`, `noupdate`, `cleanup`
(`BsRequestAction`); `BsRequestActionSubmit` deletes the source
package on accept when the value is `cleanup`.
A forward from a devel project opts out with
`SrPayload::without_cleanup`: accept with cleanup deletes the devel package.
`ObsClient::delete_package` remains the manual cleanup for the
branches server-side cleanup leaves: a superseded request's branch
and a declined request's branch.

Forwarding is a submit to the next project in the chain:
`ObsClient::forward_request` files a submit request from the devel
package to the link parent of each submit action's target package —
the same submit `request submit` files. It runs coupled to the step
that lands the request: `request accept` files it after accepting,
and `pull-request merge` files it after merging. Filed on its own,
it is a direct submit to the next project. The hop resolves from the
target package's
`<linkinfo>`; an action whose target has no link is skipped and
reported, and a broken link refuses the forward. The forwarded
description is `Forwarded request #{id} from {creator}` plus the
original description, and the `.changes` entry is the original
description. A maintained hop target files a
maintenance incident instead of a submit request. The new hard
dependency check applies to regular Factory filings only: a forward
that files a maintenance incident does not run it. An incident files
to the maintenance project, not Factory. The forwarded
payload is built with `SrPayload::new_forward`. A Factory target is
permitted from the recorded devel project and package, and the rule
is checked on the filing path. `request accept` accepts the
request and forwards it afterwards unless `--no-forward` is given.
A refused forward is reported and the work stays queued in the
devel project; the accepted request merges. `pull-request merge`
on an OBS request accepts the request and forwards it after
merging. A refused forward is reported and the work stays queued
in the devel project; the merged request is unaffected.
`pull-request merge` on a Gitea pull
request validates the forward before merging, then merges and
forwards afterwards: the target package is resolved from the
pull request's base repo and branch through its scmsync record,
and the same hop — linkinfo, recorded devel, maintenance
incident — files the forward from that package. The resolution
runs two package searches per pull request (a case-insensitive
scmsync `contains` search and an exact-name search), then one
meta read per candidate package (plus one obsinfo read when its
meta carries no scmsync); a package whose name differs
from its repo name is found by neither search when its meta
carries no scmsync, so it resolves to nothing-to-forward. A preflight
failure — a missing OBS credential, an ambiguous or
unforwardable package, a refused hop — fails with the pull
request still open. A refusal after the merge reports the
refusal and changes nothing: the merge already landed, and
there is no request to decline on that path. `--no-forward`
merges without forwarding. Dry-run performs the same preflight
without merging, when OBS credentials are available. The
source must be the package's devel project and package as OBS
records them in the link parent's package meta: a different
recorded devel, or none, refuses the forward. A link-parent
package that does not exist yet has no record to verify the
source against, so the forward is refused fail-closed.

Branch setup is creation plus upload: a fresh branch project
(`ObsClient::create_project`, `PUT /source/<project>/_meta`) and the
branch package in it (`ObsClient::create_package`, `PUT
/source/<project>/<package>/_meta`), then the files the update
carries (`ObsClient::upload_file`, `PUT
/source/<project>/<package>/<filename>` as `application/octet-stream`).
The meta PUTs return `<status code="ok"/>`; the file PUT returns the
backend's `<revision rev="N" .../>` document, and `upload_file`
returns that revision number (or `None` in dry-run). The filename rule
mirrors the server (`PackageService::FileVerifier`: `/` and a leading
`.` are excluded; at least two characters; `_meta` and `_attribute`
are reserved).
All three are DryRun-guarded like the delete: in dry-run the
creation or upload is recorded in the plan only. The client is
still built, so the operation needs credentials like any other
remote operation.

Branching, copying, and linking are the agent's package-duplication
operations, and they are one operation each whether the package is
OBS-native or git-backed: a link points at the package whatever its
backend, and a git-backed package is created the same way as a plain
one, by naming its repository and branch in `scmsync`
(`ObsClient::create_package_with_options`). Branching a git-backed
package reads the resolved source's scmsync first (the devel
package's meta when one is registered, unless the branch skips
the devel project, else the source package's meta; falling back
to one `_scmsync.obsinfo` read when the meta carries none), so
the branch names the same repository and branch. `ObsClient::branch_package` branches a
package (`POST /source/<project>/<package>?cmd=branch`, with the
nodevelproject and new-package behaviours); `ObsClient::copy_package`
and `ObsClient::copy_project` copy a package or a whole project
(`?cmd=copy`); `ObsClient::link_package` links a package by composing
its meta from the source meta and PUTting a `_link` (a scmsync-managed
source is refused upfront; the target keeps its own scmsync on the
edit-in-place path);
`ObsClient::repair_link` repairs a broken link the same way, by
editing the `_link` itself — the server repairs links only in its
commit path, which the working-copy commit takes;
`ObsClient::set_link_rev` pins or unpins a link revision, for one
package or a whole project; `ObsClient::link_to_branch` converts a
link into a branch and `ObsClient::detach_branch` detaches one;
`ObsClient::delete_project`, `ObsClient::undelete_package`, and
`ObsClient::undelete_project` delete and restore;
`ObsClient::aggregate_package` collects another package's binaries
under a new name; and `ObsClient::release_package` /
`ObsClient::release_project` release sources and binaries to a
release target as built; `ObsClient::lock` locks a project with
the server's `cmd=lock`, which records the message, or a package
by setting its `lock` flag — the message is sent but not recorded;
`ObsClient::unlock` unlocks one with a required comment;
`ObsClient::add_channels` adds the channels defined for a project
or a package; `ObsClient::add_containers` adds the maintained
containers for a package. Every one of these is
DryRun-guarded and credentialed like the create and upload calls
above.

The server is ground truth for these operations, and the library is
written against its behaviour. Two principles run through the
implementations: a mistaken assumption fails before the first write
(a non-link package handed to detach, a package that already exists
handed to a plain create, a pinned revision for a whole
project), leaving state untouched (an existing `_aggregate`, an
existing link). The repository mapping of an aggregate is validated
by the server at build time: a bad map builds as broken. Consumers see typed values only. The XML document editor
(`src/xml.rs`) and the response parsers are `pub(crate)` — the
boundary the typed surface is built on.

Remote reads: the read surface for inspecting what the distribution
holds, all typed. The reads run authenticated (see Credentials below).
`cat` reads one file at a revision (`rev`);
`download_source_to_file` streams one file to disk at a revision (a number or a srcmd5),
bypassing the transport's 100 MiB body cap and UTF-8 check, so a source tarball
downloads; `download_source_to_file_capped` is the same stream with a caller byte
cap enforced during the read, for a budget the uncapped stream cannot honour; the
directory listings (`list_files`, `list_packages`) are the server's
own `<directory>` documents. `package_log` reads the package history
(newest first — the server lists oldest first, so the log is
reversed) through `/source`, which has a credentialed route only, so
it reads with the client's credentials. `revision_patch` diffs one
revision against the previous one (revision 1 has nothing to diff
against) with per-file unified diffs (a file whose bytes are not
valid UTF-8 is listed binary with its md5 and size instead of a
diff). `search_packages` and
`search_projects` match a substring against name, title, and
description — the search is a substring match — and the term is
non-empty and `'`-free. `search_packages_by_scmsync` matches a
scmsync URL as a case-insensitive substring and
`search_packages_by_name` matches a package name exactly,
case-insensitively — the two arms the pull-request forward
resolves a repo with — and `package_scmsync` reads the package's
scmsync URL from its meta, falling back to its `_scmsync.obsinfo`
when the meta carries none (the public twin reads the public
route).
`owners`, `owners_for_binary`, `owners_for_package`, and the
project-only `project_owners` read the owner search, `maintainers`
and `project_maintainers` filter it to role `maintainer`, `whois`
reads a person, and `group_members` reads a group's members.
`create_group` writes a group document (title, email, members,
maintainers) over the group route, creating the group or updating
the group of that title to exactly the document given, so a local
instance seeds its groups through the library.
The credentialed reads require credentials, and an
unexpected response is an error. A 400 or 404 on the package-only
search returns no owners: no owner root project holds the package.
The package search leaves `limit` unset, so it returns every hit the
server reports. A 403 surfaces as `AuthFailed`. `project_diff`
classifies every package in either project — identical, differs,
only-in-old, only-in-new — with a per-file unified diff for the
packages that differ, optionally annotated with the open submit
requests involving each differing package in the new project (which
needs credentials).

Reading and acting on a request is the same shape as filing it: the
server is the authority, and the library leaves server decisions to
the server. `show_request` reads one request with its history,
`request_log` reads only the history, `search_requests` runs a
`RequestSearch` against `/search/request` (ids, projects, packages,
source/target, creators, who, states, action types, and the history
flags — the match expression is built in the library's fixed clause order),
and `request_diff` returns the submit diff, plain or wrapped in the
request XML. `change_state` moves a request (`accepted`, `declined`,
`revoked`, `review`, `new`); `accept_request`, `decline_request`,
and `revoke_request` are the named wrappers, and
`try_change_state` is the lenient form: a refused move propagates the error so the decline reason reaches the payload, while a request already in the target state reports `false` (a no-op). The dry-run reads the request back first, so a `true` answer means the request exists and is in another state — whether the server accepts the move is still the server's call. `add_review` asks a user, group, project, or
project/package to review (`ReviewTarget` validates the target up
front: at least one of user, group, project, and a package needs its
project); `list_comments` and `add_comment` read and write the
request's comments, with replies threaded under their parent. State
changes, reviews, and comment creation take the `DryRun` guard, like
deleting; the reads run unguarded. Accepting is a maintainer action,
and the boundary is the packaging guide's: an agent accepts its own
requests with explicit authorisation. The server enforces who may
move a request; the library surfaces its refusal as-is. The operations
are backend-agnostic server calls: a request is a server object
whether the package is OBS-native or git-backed.

Maintenance requests cover the other request types an agent files:
maintenance incidents, change-devel, and deletes. They use the same
shape as submit requests — a typed payload, validated at construction
and again on the filing path, filed through `SrFiling` with the DryRun
guard first and a dedup check over open requests — and the same
file-first-then-supersede refile flow where one exists.

A maintenance incident (`MaintenanceIncidentPayload`, `SrFiling::file_maintenance_incident`) carries one action per source package, from one branch project to a maintenance project. Sourceupdate is absent by default — the caller opts in to branch deletion on accept with `with_cleanup` (home sources only) — and the filing pins `source_rev` (`addrevision=1`), so the incident freezes the exact source it was filed against — submits, forwards and releases pin the same way. The server accepts only maintenance or maintenance-incident targets, and the release target must resolve to a maintenance-release project, either through `target_releaseproject` or through the source package's link target — resolved at filing time, to its update instance in both cases (patchinfo packages skip that check). `refile_maintenance_incident` is the same file-first flow as `refile`, exempting the old incident from the dedup.
A change of devel (`ChangeDevelPayload`, `SrFiling::file_change_devel`) moves a package's devel project: the source names the NEW devel package, the target names the package whose devel changes, and on accept the server sets the target package's devel to the source package. All four names are required; the action's fields are the four names.
A delete (`DeletePayload`, `SrFiling::file_delete_request`) deletes a package, a repository, or a whole project. The target is exactly one of the three, and the dedup matches the same target shape.
A multi-action request (`CreateRequestPayload`, `SrFiling::file_create_request`, `request file-multi-action`, and `request file --also-submit-json` for several submit pairs under one description, each pair's omitted target resolving like a single submit's) files several actions together under one description — submit, delete, add-role, set-bugowner, and change-devel actions in any mix, at least two — accepted or declined as a whole, the `osc createrequest` shape. Each action is the typed payload of its single-action filing, built with the request's one description, and keeps its own target; a submit action keeps its own `.changes` entry, CVEs, and source pin, so each action's diff is its pinned source against its own target. Submit sources pin together: the create carries `addrevision=1` unless every submit action pins its reviewed `source_rev` (a revision number or the expanded source md5, never a git SHA; a revision number pins a plain source only — a link/service source refuses it, since the expanded tree moves while the number stands), which filing verifies is still the source's current revision — a mixed request is refused, since `addrevision` is request-level. Duplicate actions, two submit actions landing on the same target package, two set-bugowner actions on the same target, and a delete of a package or project another action in the same request touches are refused at construction. Filing runs every action's single-action guards before anything files — submit devel verification, new-dependency and source-validator checks, scmsync-target, SLE/SLFO, and freshness checks live, open-request dedup for the other types, the delete devel-package guard, the change-devel git-backed guard — and a refusal on any action refuses the whole filing, so no partial request is created. Live, the filer's open submit requests for each submit hop are superseded file-first and each hop is swept for a foreign duplicate, as a single submit is. Auto-accept (`accept_at`) is request-level and only when every action is a delete. Maintenance-incident, maintenance-release, and release actions are not variants: their payloads already file multi-action requests through their dedicated leaves. A set-bugowner request also files on its own (`SetBugownerPayload`, `SrFiling::file_set_bugowner`, `request file-set-bugowner`), deduped on its target like add-role.
The dedup search matches on source/target, state (`new` or `review`), and action type (`action/@type`, filtered server-side); the response parser re-checks the type, and narrows further client-side where the search falls short: a delete dedup matches the target shape (a whole-project delete blocks any delete in the project, a package delete only the same package, a repository delete the same repository or a whole-project filing), and an incident dedup matches the release project.
Branching a maintained package (`ObsClient::maintained_instances`, `ObsClient::maintenance_branch`) goes through the branch command (`POST /source?cmd=branch`): the listing is the dry-run report — which projects carrying the attribute hold the package, with the devel package when there is one and where the branch would land (the parser translates `:` to `_` in the reported target package, matching the live branch name) — and the live branch creates the branch project (by default `home:<user>:branches:OBS_Maintained:<package>` — the attribute, with `:` → `_`) and returns where it landed. The attribute defaults to `OBS:Maintained`, the update project attribute to `OBS:UpdateProject`. `ObsClient::project_update_project` reads one project's recorded `OBS:UpdateProject` value as the typed incident-target proof: `Some` names the update project the server records, `None` (the empty `<attributes/>` answer) proves the project records none and no target may be guessed from its name, and a 404 or malformed value is an error, never `None`. These are library leaves only, with no CLI command. The live branch is DryRun-guarded like the other mutations. A direct write into a maintained product is refused (`MaintainedProductWrite`, exit 40). A package whose resolved source — itself, or its devel package when one is registered — carries `<scmsync>` or a `_scmsync.obsinfo` is refused client-side before any POST, naming the source, the scmsync URL, and the fork route (fork the git repository, then create the branch package from the fork). Branching and forking stay separate operations.
Refile exists for maintenance incidents. A change-devel or delete request is filed fresh; superseding one is a manual step (`ObsClient::supersede_request`).

The maintenance semantics follow the OBS API server code
(`BsRequestActionMaintenanceIncident`,
`BsRequestActionChangeDevel`, `BsRequestActionDelete`,
`BranchPackage` on open-build-service master).

Build status is the read side of a package's build: what state it
is in, why it is there, and what it produced. The methods are the
same whether the package is OBS-native or git-backed — the build
service serves both through the same `/build` API, one operation for
both. An agent asks them when it needs to know
whether a package built, what blocked it, and what came out:

`results` reads the build matrix for a project (one cell per repository/architecture, with the per-package codes inside); `wait_for_results` polls it until it settles — every cell clean, every cell and package out of waiting — with plain two-second polls and a timeout at the deadline (the caller then re-reads with `results`). `build_verdict` judges one package over the judged scope — the plain build and each multibuild flavour on Tumbleweed and Leap 16 by default, x86_64 and aarch64 — from `results`: GREEN when at least one judged build is green from the current sources, or every judged cell is pre-existing, and no judged red is this change's failure (with `--require-all`, every judged cell must be green from the current sources, or a judged pre-existing), FAILED on a red that is this change's failure (unresolvable/broken outright; a `failed` code counts unless its job is known to be from older sources), QUEUED-STUCK when nothing is green and only `scheduled` or `scheduling` cells remain, 30+ minutes after the last commit and after the last finished job in each waited repository/architecture, BLOCKED-UPSTREAM when nothing is green, no red is this change's failure, and only `blocked` cells remain, each `blocked` in the link origin too. A red the link origin has too — under the same code, and for unresolvable with the same missing capabilities — is a PRE-EXISTING note, never a failure; a red on a cell the origin never built — the origin has the cell but its job history shows no successful build — is PRE-EXISTING too, while a red on a repo/arch/flavour the origin lacks is judged on its own currency, never pre-existing. A Factory target drops Leap 16 from the scope. When the package has no link origin, the submit target is the comparison reference instead: a red the target has too reads as pre-existing, under the same rules as the origin, and the payload names it under `reference` with `kind: "target"`. With `--repo`, `--arch`, or `--all` the verdict is unscoped — no link-origin comparison, so no PRE-EXISTING note and no BLOCKED-UPSTREAM. It polls while the verdict is PENDING until the deadline; a deadline of zero judges once. With `--event-bus`, a server-sent event feed wakes the wait between polls, opening the feed at most 3 times in one wait and rechecking at least every 30 s while the feed is up, falling back to polling when the feed is lost. `wait_for_results` and `build_verdict` both omit `oldstate`: the server long-polls on an unchanged state, up to five minutes, outrunning the transport's per-read timeout. A multibuild flavor travels as `pkg:flavor` with `multibuild=1` and `locallink=1`; older servers reject `multibuild`, so the read fails there. The origin is read for any non-skipped judged cell, so a green cell the origin disables is not judged; a job whose currency cannot be told is a lookup error.
`build_log` reads the raw log text (`nostream=1`); `build_status` reads the package's build code (`succeeded`, `failed`, `unresolvable`, ...); `job_status` reads the running job, if any.
`buildinfo` reads the dependencies a build pulls in — and the error blocking a build at startup. An unresolvable build surfaces its missing dependencies as the error, as a comma-separated list (`unresolvable: dep, dep, ...`).
`build_history` lists the completed builds, newest first; `job_history` lists the build jobs that ran in a repository. Match a job-history entry's `srcmd5` against the package's current revision to check a green build is from the current source.
`rebuild_decision` composes the status, job-history, and log-tail reads into whether a `failed`/`broken` cell is worth re-triggering: below the caller's consecutive-failure threshold (`meta change` jobs aside), or at/above it with the stuck-job marker in the log tail. An `unresolvable` or already-pending cell skips on its current code alone, so a second ask never re-triggers queued work; the threshold is the caller's policy, with no baked-in default.
`list_binaries` lists the built files (binary RPMs plus the build artifacts: `_buildenv`, `_statistics`, `rpmlint.log`, the `.src.rpm`, `-debuginfo` and `-debugsource` when built); `download_binary` downloads one by name as raw bytes, capped at 100 MiB by the transport's body limit;
`download_binary_capped` bounds that read at a caller cap;
`download_binary_to_file` streams one to disk unbounded, and
`download_binary_to_file_capped` streams a larger file to disk under a caller cap enforced during the read; `fileinfo` reads its RPM header fields (name, epoch, version, release, arch, source, summary, description, disturl, size, mtime) and dependency lists (plain view: provides, requires, prerequires, conflicts, obsoletes, recommends, supplements, suggests, enhances), with the `fileinfo_ext` view naming the providing/requiring packages per dependency.
`fileinfo_with_filelist` adds the file list (`withfilelist=1`): one plain path per entry the file carries, with no directory, ghost, digest, mode, link-target, or owner metadata.
`merged_repo_cells` reads the merged-repo snapshot an installcheck judge consumes: one cell per candidate build-results cell where the package (or a multibuild flavour) succeeded in the candidate project (results naming another project never select a cell), carrying the candidate binaries beside the whole published target repository of the same name in the target project. Candidate binaries are the cell's `.rpm` files excluding the source RPMs (`.src.rpm`, `.nosrc.rpm`) and the debuginfo/debugsource binaries (those publish to the separate debug repository, not the target repository), each read through the fileinfo file list and its own RPM header (downloaded to a temporary file under a byte cap enforced during the stream, parsed header-only), cross-checked on name, arch, EVR, and file paths, with prerequires merged into requires, the header's file directory/ghost kind, digest, link target, mode, and owner, and the header SOURCERPM tag as the binary's source identity (name, version, and release; absent is unknown, a malformed sourcerpm an error). The target side is the union of the published repodata of the rpmmd download-on-demand sources reachable through the target repository's paths and downloads that serve the cell, every architecture row its download's archfilter allows kept (the archfilter gates each row, so a negated architecture excludes that architecture's rows; multilib and duplicate name-and-architecture versions included, only an exact duplicate pkgid with identical metadata across sources deduplicated first-source, the same pkgid with differing metadata an error): primary and filelists are checksum-verified, parsed whole under caps, and joined by pkgid, so target files carry their directory/ghost kind, and a target binary co-owning a candidate path (usrmerge aliases included, planned before any fetch, refusing whole past 64 co-owners) carries per-file digest, link target, mode, and owner read from its own RPM header after the whole RPM downloads under per-binary (2 GiB) and total (8 GiB) byte caps and verifies against its primary pkgid, cross-checked on name, arch, EVR, and file paths; every other target file's identity fields are unknown, and each target row carries the source identity its primary `rpm:sourcerpm` spells (the final two hyphen segments are the source version and release, never assumed to equal the binary EVR; a row without one has unknown source, a malformed one is an error). `complete` is that whole published repository fully read; binaries built in the target or an intermediate path repository but not published into the repodata are not in the published repository and are not enumerated. A target with no rpmmd source reachable that way, an unsupported or unreadable reachable source, an empty published target, and any incomplete read are errors: a returned cell is always complete and judged, never partial, and it carries the target snapshot identity (`target_identity`) from the same repomd documents whose checksums the read verified. The target side also stands alone for a consumer that caches a whole-distro index: `target_repo_snapshot` returns the whole published repository with its `RepoSnapshotIdentity` attached, and `repo_snapshot_identity` is the cheap repomd-only probe of that identity (per serving source: URL, download arch and archfilter, repomd revision, primary and filelists checksums, sorted), so a cached index is revalidated without re-reading whole-distro metadata. An unreadable or unsupported reachable source, unverifiable metadata checksums, and no reachable source are errors from the probe exactly as from the snapshot read: a partial or empty identity never reads as proven, and the probe alone never proves snapshot content. `candidate_repo_cells` is the candidate-only leaf for a consumer holding that cached index: the judged cells' candidate binaries (read exactly as `merged_repo_cells` reads them) beside the target snapshot identity, probed repomd-only and shared across the call's cells, with no target primary/filelists download; no succeeded cell is an empty list with the target unprobed, and an unreachable or unreadable target source is an error, never a cell carrying a partial or empty identity. A consumer without a cached index for the identity still reads the target through `target_repo_snapshot` or `merged_repo_cells`; a cached index carries no per-file co-owner identity, so a co-owned file judged from the cache stays undecided until the merged cell is re-read, and a snapshot alone fills no file identity because without a candidate there is no co-ownership to bound the read by. `merged_repo_cells_mapped` and `candidate_repo_cells_mapped` take explicit `RepoCellMapping` values instead of the same-name target: only a succeeded cell a mapping names is judged, against the mapping's target project and repository (the cell's `repository` stays the candidate repository, `target_repository` carries the mapping's target), an unmapped succeeded cell is neither read nor probed, a mapping whose cell did not succeed selects nothing, and a duplicate or invalid mapping is `InvalidInput`. These are library leaves only, with no CLI command.
`dependson` lists which packages each package depends on for its build; `whatdependson` is the reverse (a rebuild of the package triggers a rebuild of each of them): each entry's `dependencies` are the packages depending on the queried package.
`whatdependson_substring` reads the whole dependson table and keeps only the packages whose build dependencies contain the needle as a substring, with each entry's `dependencies` narrowed to the matching tokens: the rebuild scope of a soname bump, the typed form of the packaging skill's `rdeps.sh` substring pass.
`check_constraints` lists the worker ids satisfying a `_constraints` document. It is a read-only query, exempt from the dry-run guard. None posts an empty body, which the server accepts. The constraints document is the typed `BuildConstraints` model, parsed fail-closed and rendered by the library; no raw XML crosses the public API.
`list_repositories` reads the project's repositories (names, architectures, the repositories they build against) from the project meta. `add_repository` adds one (name, architectures, and the repositories it builds against, with an optional publish-disable flag); a duplicate name fails; `remove_repository` removes one, tolerating a missing name (it writes only when a stale publish-disable entry for it remains). Both edit the project meta in place and PUT it back, so unknown elements survive the edit; both take the dry-run guard.

All of the build reads are typed, including `check_constraints`,
whose constraints document is the typed model, and the parsers
are `pub(crate)`. The trait has `get_bytes` with a default
implementation that returns an error (existing implementors keep
compiling) and `UreqClient` overrides it,
sharing the GET retry loop with `get_with`. The download is capped at 10
MiB by the transport's body limit like every read.

The 404 conventions follow the devel-project precedent: a missing
log reads as `None` (the package is unbuilt, or does not
exist — the server answers 404 for both, so the caller checks
the package exists when the distinction matters); a missing status
reads as `None` too, but through `code="unknown"` with a 200 — the
server only 404s when the package/project does not exist. A
missing binary list reads as an empty list (an unbuilt package
answers 200 with an empty list; only a nonexistent package or
project 404s). A missing job reads as an empty jobstatus element,
so `job_status` returns `None` for it — while a 404 there is an
error (unknown project/package), as it is for the histories, the
buildinfo, the dependency info, a download, and a fileinfo. A
malformed document is a server error.

Credentials: every remote operation needs OBS credentials — reads
(devel project, devel version, file and directory reads, meta, link
target, project diff, package diff, revision patch, repository list,
package log, top-level project listing, maintained-instances listing,
open-SR search, package and project search, owner search, reading a
person) and writes (filing POST, superseding, deleting, creating,
uploading, repository add and remove, every `/build` read, and every
request read and act) alike. Client construction refuses without
credentials (`MissingCredentials`, exit 51) before any backend is
contacted, in dry-run as in live runs. api.opensuse.org accepts
SSH Signature credentials (preferred; public key registered in
SUSE ID at id.suse.com) and Basic credentials as a fallback only;
Bearer is refused there and serves supporting instances. Requests carry credentials over cleartext http only to a
loopback host (the transport guard in `http.rs`).

Dry-run is the default (`DryRun::default()`): every
mutating operation goes through the single guard (`DryRun::allow`)
before any write or API call. Reads run ungated. The library builds
and files the submit-request payload; the caller owns the package
work: branching, bumping, cleaning, building, and gating.

The OBS API base is `https://api.opensuse.org` by default. A custom
base is accepted for a test instance (`ObsClient::with_base`): it must
be `https://` with a host, or `http://` on a loopback host. URLs are
built with the encoders from `url.rs` (one encoder per context); the
base itself is carried as a string: the URL builder rejects
`http://` bases, and the test instance is plain http on loopback.

## Output contract

Stdout is only the result payload (JSON by default, one uniform `--format` across every command). Every diagnostic, progress line, warning, and error goes to stderr. Verbosity leaves stdout unchanged.
The debug channel (`--debug`, or `GEECTL_DEBUG=1`) is the one exception to silence on stderr: human-readable lines prefixed by component (`http:`, `retry:`, `decision:`, `config:`), one level, off by default, identical in both output formats. `--debug-body` also prints request and response bodies, capped at 2048 bytes, redacted, headers excluded; binary bodies are excluded. The channel excludes secret values, and a failure in the channel leaves the run unaffected. The binary wires it through the Debug sink.
JSON output treats server text as data. Human-readable output is rendered from parsed data through one renderer that escapes by construction. Server text is printed only through the renderer.
All input arrives via flags. Missing required input fails fast with a structured error naming the missing flag.

## Configuration

One config file: `$XDG_CONFIG_HOME/geectl/config.toml` (default `~/.config/geectl/config.toml`). Explicit precedence, documented in one place: flag > environment variable > config file > built-in default. The built-in defaults are `https://api.opensuse.org` (OBS) and `https://src.opensuse.org` (Gitea).
A `config show` command prints the effective configuration with the source of each value. Two config files found is an error.
A `config init` command writes the template (endpoint URLs, the output-format default, named instances, the changelog identity, and local-build settings; never credentials) under `--live` (dry-run by default) and fails when the file exists.

## Testing

Three layers:

1. **Fixtures per-PR (gating).** Fast, deterministic, recorded responses.
   Every PR runs them; they gate the merge.
2. **Live Gitea tests per-PR (gating).** A disposable Gitea container
   is provisioned in the `test` job, and `tests/gitea.rs` authenticates
   against it with geectl's own `EnvGiteaAuth` and does real API calls
   (read the user, create a repository, read it back, list it),
   asserting on server state. They gate because they are fast (a single prebuilt image).
3. **Live tests against live OBS instances (separate CI job).**
   Two temporary OBS instances and a disposable Gitea instance are
   spun up; the `live`, `live_obs`, `live_cross_instance` and
   `e2e_flow` targets and the live-gated `cli_gitea` library tests
   assert the CLI's changes on **server state**. This runs on every
   pull request, on every push to main, weekly and on demand. It is
   a required status check. It exists to catch drift as the servers
   change underneath us. The OBS instances are slow (source checkout
   + frontend build, minutes); the frontend build reuses a BuildKit
   cache in CI.

Beside the layers, two live jobs do not gate pull requests:
`scmsync-live` (the Gitea↔OBS scmsync bridge harness, weekly and on
demand) and `local-build-live` (preserved-root chroot tests against
the real Leap projects, on pushes to main, weekly and on demand —
never on pull requests, because the credentialed tests must not run
PR-controlled code with repository secrets in env).

### The live layer in detail

**Provisioning (`tests/live/`).** Each instance is the OBS project's
own development container setup, trimmed to what the live tests need:
MariaDB, memcached, the backend, and the frontend (the API). The build
worker is omitted from the container set. The images are the published OBS master images at
`registry.opensuse.org/obs/server/unstable/containers/containers/openbuildservice/<name>`;
the frontend is built from the OBS source (`src/api`); the published
images cover the rest. `provision.sh` clones the
OBS source (depth 1, plus the pinned obs-build release tarball
installed into `src/backend/build` because the OBS submodule pin
predates the apk backend; the maintenance workflow's pin-bump job opens a
bump PR when a newer dated obs-build release appears). Master, not
a release, on purpose: production api.opensuse.org deploys master
(`/about` reports `2.11~alpha.<date>.<master commit>`), and the
fixture needs master-only features the 2.10.x release lacks — the
scmsync frontend and `bs_dodup`'s apk download-on-demand. The
obs-build tarball is the one pinned piece, because even master's
submodule pin lags the apk backend. It builds
the frontend, runs `rake dev:bootstrap` (which creates the database
and seeds the Admin user), polls the public `/about` endpoint until
the API answers, and probes the backend source server until it
answers. `teardown.sh` removes the containers and volumes.

**Schedule.** The `live` workflow runs on every pull request, on every push to main,
weekly (Mondays 06:00 UTC) and on demand
(`workflow_dispatch`), on a GitHub-hosted runner. It is a required
status check. It is slow (source checkout, frontend build,
bootstrap); the timeout is 60 minutes. The frontend image build reuses
BuildKit's GitHub Actions cache (`tests/live/docker-compose.cache.yml`,
loaded only when `LIVE_CACHE` is set), so repeat runs skip the gem
install for an unchanged OBS source; the cache is
content-addressed, so a changed OBS master still rebuilds the
affected layers. CI provisions two OBS instances (the second,
on port 3001, for the cross-instance tests) plus a disposable Gitea
instance joined to the first stack's network, so the OBS backend
reaches it by container name for the e2e-flow bridge legs.

**Harness (`tests/live.rs`, `tests/live_obs.rs`,
`tests/live_cross_instance.rs`, `tests/e2e_flow.rs`, and the
live-gated `cli_gitea` library tests).** The tests are env-gated per
arm (`GEECTL_LIVE_URL`, `GEECTL_LIVE_URL_2`, `GEECTL_GITEA_URL`,
`SCMSYNC_GITEA_URL`): the gate skips a leg when its URL is unset, so
`cargo test` stays green with no instance; the workflow's
`*_REQUIRED` / `*_EXPECTED` markers turn a missing URL into a panic
there, so broken wiring cannot silently skip coverage. With the
URLs set, they assert on live server state
through geectl's own HTTP client: `GET /about` returns a real OBS
(title + non-empty revision), a missing project maps to geectl's
`NotFound`, and the project list at `GET /source` returns a `<directory>` of
`<entry>` elements. The mutation assertions create a project through geectl and read it
back (`live_create_project_shows_up_on_server`), upload a file
and read it back (`live_upload_file_reads_back_on_server`, in
`tests/live_obs.rs`: the bytes and the revision number), read the
remote state back through the read operations
(`tests/live_obs.rs`: cat at a revision, download at a revision,
directory and project
listings, log newest-first with a range, revision patch, meta, search,
owners, whois, link target, project diff), and file
real submit requests and assert on the server state they leave behind
(`tests/live_obs.rs`: filing, refile, and accept-time cleanup,
plus the request read/act tests — show, log, state changes, reviews,
comments, diff, and search — which read and change live requests
through the library and assert on the server state they find, and the
maintenance tests — incident filing and dedup, incident refile,
incident accept creating the incident project, change-devel accept
re-pointing the devel, delete accept deleting the package, and the
maintained listing plus live branch).

The branch, copy, link, and release operations are covered the same
way: live tests that create the server state through geectl and read
it back (`tests/live_obs.rs`) — a branch that shows up as a
linked package, a copy whose file reads back, a link whose `_link`
and meta read back, a repair that unbreaks the link, a revision
that lands on the link, a conversion and a detach that leave the
expected sources, a delete and a restore verified by re-read, an
aggregate whose `_aggregate` reads back, a release the server
accepts, a git-backed package whose `<scmsync>` reads back. Every
test uses names unique to itself (a process id plus a nanosecond
timestamp): the tests run in parallel against one shared instance.

**Plain HTTP on localhost is the single exception to the
https-only URL rule.** The OBS development frontend serves plain HTTP,
TLS-free, and a self-signed certificate fails geectl's always-on TLS
verification. The instance is
loopback-only (the harness rejects any non-loopback URL outright),
ephemeral (created fresh per run, destroyed after), and the
credentials are ephemeral (the OBS development default). The raw
probes in tests/live.rs (/about, /public/source existence checks)
run unauthenticated; every ObsClient read and mutation test
authenticates with the bootstrap admin credentials, sent to the same
loopback-only ephemeral instance. The harness talks to the instance
through `UreqClient` directly, bypassing `UrlBuilder` (which rejects
`http://` bases) — the exception is confined to the live test
targets and the live-gated `cli_gitea` tests, against loopback-only
ephemeral instances.

## Distribution

geectl is distributed as an OBS package with tagged releases, fetched via
zypper. Containers fetch the released version.
