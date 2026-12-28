# Consumer harness — local OBS + Gitea for consumer e2e proof

One command brings up a local OBS instance and a disposable Gitea,
seeds a deterministic fixture, and writes an env file a consumer
(freshcrab's batch proof legs are the motivating case) can source to
run filing flows end to end without ever inserting into live OBS.

```sh
bash tests/consumer-harness/harness.sh up
set -a; . tests/consumer-harness/.env.local.geectl-consumer; set +a
# ... consumer proof against $GEECTL_OBS_URL / $GEECTL_GITEA_URL ...
bash tests/consumer-harness/harness.sh down
```

`harness.sh seed` re-seeds an already-running stack (idempotent,
marker-checked). `up` is not idempotent over its own running stack:
it refuses a busy port, its ownership marker, and its own existing
Gitea container/volume, so restart is `down` then `up`. The env
file is per project (`.env.local.<project>`, with the ownership
marker beside it at `.env.local.<project>.owner`), like the Gitea
names, so parallel stacks in one checkout do not overwrite each
other's env or marker. Overrides:
`CONSUMER_HARNESS_OBS_PORT` (3120), `CONSUMER_HARNESS_GITEA_PORT`
(3121), `CONSUMER_HARNESS_PROJECT` (`geectl-consumer`),
`CONSUMER_HARNESS_ENV_FILE`, `CONSUMER_HARNESS_GITEA_CONTAINER` /
`_VOLUME` / `_TOKEN_FILE`, `CONSUMER_HARNESS_WORKER`,
`CONSUMER_HARNESS_ARCH`, `GEECTL_BIN`, `CONTAINER`,
`OBS_SOURCE_DIR` — see the header of `harness.sh`.

## Design: reuse, do not duplicate

The provisioning already existed and is reused:
`tests/live/provision.sh` / `teardown.sh` (OBS from its own
development containers, Admin development seed, loopback-only) and
`tests/gitea/provision.sh` / `teardown.sh` (single pinned Gitea
container, token in a 0600 file). The live test targets
(`live`, `live_obs`, `live_cross_instance`, `e2e_flow`) seed
per-test, uniquely-named state from Rust; that is the right shape
for geectl's own suite and the wrong shape for a consumer, which
needs stable names it can assert against. What this directory adds
is only:

- a joint `up` / `down` with non-colliding defaults (the live
  suite's second OBS stack and Gitea both default to port 3001);
- per-stack Gitea names derived from the project
  (`<project>-gitea`, `<project>-gitea-data`,
  `tests/gitea/.gitea-token-<project>`), so parallel stacks on one
  host cannot delete each other's Gitea — provision's stale
  removal and teardown are scoped to the named container/volume,
  and `down` is gated on the ownership marker `up` wrote (with
  the runtime holding the container recorded in it);
- Gitea attached to the OBS compose network under that container
  name, so the scmsync bridge route is
  `SCMSYNC_GITEA_URL=http://<project>-gitea:3000` for this stack;
- a deterministic seed (`seed.py`) driven through the geectl CLI
  with `--live`, the same mutation path a consumer uses;
- an env-file contract (below) instead of each consumer
  re-deriving ports, credentials, and the token path;
- an opt-in build-worker leg (`CONSUMER_HARNESS_WORKER=1`, below).

## The seed fixture

Three projects — `consumer-home`, `consumer-devel`,
`consumer-target` — each holding `consumer-pkg-a`, `consumer-pkg-b`,
and `consumer-pkg-c` with a buildable spec and a `.changes` file:
home at version 1.1, devel and target at 1.0. The target packages
record `consumer-devel` as their devel project. One open submit
request (`CONSUMER_HARNESS_SR_ID` in the env file) files
`consumer-home/consumer-pkg-a` to `consumer-devel` without cleanup.
Three packages is the small-batch shape: enough for a multi-action
filing, a subproject branch, and per-package assertions, without
pretending to be a full Factory stand-in.

One git-backed package is seeded too: the Gitea repository
`geectl/consumer-pkg-git` (spec + `.changes` on `main`, pushed over
loopback git with the token in an askpass file) wired into
`consumer-devel/consumer-pkg-git` as a scmsync package. The seed
waits for the bridge sync to land the pushed commit on OBS
(`_scmsync.obsinfo` commit equals the pushed HEAD) before it
reports success, so the git-backed route is a proven fixture, not
wiring a consumer must still exercise first.

Seeding is fail-closed:

- `seed.py` only accepts bare `http://` loopback OBS/Gitea bases
  and a scmsync base naming loopback or exactly this stack's
  Gitea container (`--gitea-container`, one DNS label; dotted,
  underscored, and integer/hex IP spellings such as `2130706433`
  or `0x7f000001` are refused; a digit-start name such as
  `9stack-gitea` is valid), refusing anything else before any
  request, so it cannot seed a live instance. State-check reads
  never honour proxy environment variables or redirects (a 3xx is
  unread state, never a hop forwarding credentials; the git seed
  pins `http.followRedirects=false`), and subprocesses run with a
  hermetic environment (no inherited `GIT_*` or system/global
  git config).
- All fixture state is preflighted before the first mutation: a
  project or package whose parsed `<title>` is not exactly the
  harness marker, a marker package whose spec/`.changes` drifted
  from the fixture, a devel linkage naming another
  project/package, a git package wired to another repo, a Gitea
  token belonging to another login, a foreign Gitea repo,
  repository or prjconf, or an unreadable state is refused
  pre-write, never overwritten (an exact devel linkage is left
  untouched, not rewritten). The git seed refuses a repo
  carrying foreign branches, tags, extra tracked files, or
  non-regular (symlink/gitlink/executable) entries before writing
  any fixture file.
- `harness.sh up` refuses a busy (listening or bound) port and
  refuses to replace its own Gitea container/volume found
  list-based on any runtime that could hold them (explicit
  `CONTAINER`, docker, podman; a listing failure on a reachable
  runtime refuses rather than provisioning blind). It then writes
  the ownership marker atomically — the concurrent-`up` lock —
  before provisioning, and records the runtime holding the
  container in it. `down` only tears the stack down when that
  marker names this stack, removes the Gitea names from the
  recorded runtime only, and keeps env/marker when teardown
  fails so a retry can finish. Without a marker `down` deletes
  nothing.
- Ambient environment does not decide the stack:
  `CONSUMER_HARNESS_WORKER` is exactly `0` or `1`, the OBS
  provision runs with `LIVE_WORKER`/`LIVE_ENABLE_DOD` set from it
  (unset at `0`, whatever ambient `LIVE_*` says) and the cache
  opt-ins stripped, and the Gitea provision runs with the fixture
  user pinned and ambient password/email/`GITHUB_ENV` stripped.
  In `tests/live/provision.sh` itself every boolean opt-in
  (`LIVE_WORKER`, `LIVE_ENABLE_DOD`, `LIVE_CACHE`, `DOD_CACHE`)
  is exactly `1` to enable, unset/`0` to disable, anything else
  refused before any side effect.
- Re-seeding reuses marker state and identical files; the submit
  request is filed fresh and supersedes the filer's own open
  request for the same hop.

Credentials are the OBS development defaults (`Admin` / `opensuse`,
published in the OBS repo's `src/api/db/seeds.rb`) for a
loopback-only ephemeral instance. The env file is written 0600,
values shell-quoted, and carries the Gitea token *path*, never the
token.

## Build-worker leg

`CONSUMER_HARNESS_WORKER=1 bash tests/consumer-harness/harness.sh up`
also starts the privileged build worker (one worker, one job; see
`tests/live/docker-compose.worker.yml`) with download-on-demand
enabled, seeds `consumer-devel` with one repository (`standard`,
the single host arch, DoD against the Tumbleweed OSS repository)
plus the consumer prjconf (`prjconf` in this directory: the plain
resolver directives derived from the Tumbleweed config, macro
lines dropped or expanded — the full config is refused by
`prjconf set` validation and is more than a fixture needs), and
waits for `consumer-devel/consumer-pkg-a` to build `succeeded`
there before reporting success. A settled non-succeeded code or a
timeout fails the seed — build proof is never faked, and a
`succeeded` cell that already existed before a worker-affecting
mutation in the same run (repository/prjconf created, package
created or files uploaded over a reused repository) does not
count: the wait requires a clean, non-dirty cell under a changed
results state. Teardown
removes the worker with the compose project (the live teardown
always loads the worker override, so no orphan survives `down`).

Two backend pieces the development stack does not start or fix up
itself are handled by `tests/live/provision.sh` under the same
opt-ins: `LIVE_ENABLE_DOD=1` starts `bs_dodup` and fails closed
unless it is running, and the worker leg hands the development
sign keyring to the signd user so builds leave `signing`.

The worker is opt-in because it is privileged and the first build
fetches the base-system closure through DoD (minutes). Filing,
branching, request and scmsync legs do not need it.

## Env-file contract

| Variable | Meaning |
|---|---|
| `GEECTL_OBS_URL`, `GEECTL_LIVE_URL` | local OBS base (`http://127.0.0.1:3120`) |
| `GEECTL_OBS_USERNAME`, `GEECTL_OBS_PASSWORD` | development-default admin |
| `GEECTL_GITEA_URL` | local Gitea base (`http://127.0.0.1:3121`) |
| `GEECTL_GITEA_TOKEN_FILE` | this stack's 0600 token file |
| `SCMSYNC_GITEA_URL` | backend-facing Gitea base (`http://geectl-consumer-gitea:3000`) |
| `CONSUMER_HARNESS_SEED_PROJECTS` / `_PACKAGES` | seeded names, comma-separated |
| `CONSUMER_HARNESS_GIT_PACKAGE` / `_GIT_REPO` | git-backed package / repo |
| `CONSUMER_HARNESS_GIT_HEAD` | pushed git fixture HEAD the bridge synced |
| `CONSUMER_HARNESS_WORKER` | `1` when the worker leg ran, `0` otherwise |
| `CONSUMER_HARNESS_BUILD_REPOSITORY` | worker leg only: `consumer-devel/standard/<arch>` |
| `CONSUMER_HARNESS_SR_ID` | the seeded open submit request |

## Bounds

- `consumer-home` is a plain project, not a `home:<user>` branch
  project, and the seed request files `--without-cleanup`: accepting
  it does not delete the seed source. A consumer proving cleanup
  semantics branches its own home project on the instance.
- The worker leg is single-arch, one repository, on
  `consumer-devel` only; other projects carry no repository, so
  their build cells stay empty by design.
- A stack brought up before the ownership marker existed has no
  marker, so `down` will not tear it down: remove its containers
  by hand once, or `up` fresh. `seed` alone never writes a
  marker and never authorises a teardown.
- First `up` is slow (OBS checkout plus frontend image build,
  minutes); later runs reuse both. Unit tests for the seed's
  validation, preflight and idempotency, and for the harness
  shell boundary against stub runtimes, need no containers:
  `python3 -m unittest discover -s tests/consumer-harness -p "test_*.py"`.
