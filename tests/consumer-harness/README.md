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
marker-checked). `up` is not idempotent over its own running stack
(it refuses the busy ports / existing Gitea names); re-seed with
`seed`, or `down` first. Overrides: `CONSUMER_HARNESS_OBS_PORT`
(3120), `CONSUMER_HARNESS_GITEA_PORT` (3121),
`CONSUMER_HARNESS_PROJECT` (`geectl-consumer`),
`CONSUMER_HARNESS_ENV_FILE`, `GEECTL_BIN`, `CONTAINER`,
`OBS_SOURCE_DIR` — see the header of `harness.sh`. Parallel stacks
on one host use a distinct project and ports: the Gitea
container/volume/token names and the env/owner files derive from
the project (`<project>-gitea`, `<project>-gitea-data`,
`.gitea-token.<project>`, `.env.local.<project>`), and the
container name is the scmsync bridge hostname on that stack's OBS
network (`http://<project>-gitea:3000`).

## Design: reuse, do not duplicate

The provisioning already existed and is reused verbatim:
`tests/live/provision.sh` / `teardown.sh` (OBS from its own
development containers, Admin development seed, loopback-only) and
`tests/gitea/provision.sh` / `teardown.sh` (single pinned Gitea
container, token in a 0600 file). The live test targets
(`live`, `live_obs`, `live_cross_instance`, `e2e_flow`) seed
per-test, uniquely-named state from Rust; that is the right shape
for geectl's own suite and the wrong shape for a consumer, which
needs stable names it can assert against. What was missing, and
what this directory adds, is only:

- a joint `up` / `down` with non-colliding defaults (the live
  suite's second OBS stack and Gitea both default to port 3001);
- Gitea attached to the OBS compose network, so the scmsync bridge
  route works the same way it does in the live job;
- a deterministic seed (`seed.py`) driven through the geectl CLI
  with `--live`, the same mutation path a consumer uses;
- an env-file contract (below) instead of each consumer
  re-deriving ports, credentials, and the token path.

## The seed fixture

Three projects — `consumer-home`, `consumer-devel`,
`consumer-target` — each holding `consumer-pkg-a`, `consumer-pkg-b`,
and `consumer-pkg-c` with a spec and a `.changes` file: home at
version 1.1, devel and target at 1.0. The target packages record
`consumer-devel` as their devel project. One open submit request
(`CONSUMER_HARNESS_SR_ID` in the env file) files
`consumer-home/consumer-pkg-a` to `consumer-devel` without cleanup.
Three packages is the small-batch shape: enough for a multi-action
filing, a subproject branch, and per-package assertions, without
pretending to be a full Factory stand-in.

Seeding is fail-closed:

- `seed.py` only accepts a bare `http://` loopback base URL and
  refuses anything else before making a request, so it cannot seed
  a live OBS instance.
- A project or package that already exists without the harness
  marker `<title>` (exact XML title comparison, preflighted for
  every target before the first mutation) is refused, never
  overwritten; an unreadable state (non-200/404, unparsable XML)
  refuses too. Seed state reads never honour proxy environment
  variables.
- `harness.sh up` refuses a busy (listening or bound) port and
  refuses to replace an existing Gitea container/volume under its
  namespaced names on any reachable runtime (docker and podman are
  both checked), which may belong to another stack, and refuses an
  env file whose ownership marker already exists. `down` only tears
  those names down when the marker content matches this stack's
  project/names, and keeps env/marker on teardown failure so a
  retry can finish.
- Re-seeding reuses marker state and identical files; the submit
  request is filed fresh and supersedes the filer's own open
  request for the same hop, so exactly one of the filer's stays
  open (another filer's open request for the hop remains).

Credentials are the OBS development defaults (`Admin` / `opensuse`,
published in the OBS repo's `src/api/db/seeds.rb`) for a
loopback-only ephemeral instance. The env file is written 0600 and
carries the Gitea token *path*, never the token.

## Env-file contract

| Variable | Meaning |
|---|---|
| `GEECTL_OBS_URL`, `GEECTL_LIVE_URL` | local OBS base (`http://127.0.0.1:3120`) |
| `GEECTL_OBS_USERNAME`, `GEECTL_OBS_PASSWORD` | development-default admin |
| `GEECTL_GITEA_URL` | local Gitea base (`http://127.0.0.1:3121`) |
| `GEECTL_GITEA_TOKEN_FILE` | 0600 per-stack token file |
| `CONSUMER_HARNESS_GITEA_CONTAINER` | Gitea container / scmsync bridge hostname |
| `CONSUMER_HARNESS_SEED_PROJECTS` / `_PACKAGES` | seeded names, comma-separated |
| `CONSUMER_HARNESS_SR_ID` | the seeded open submit request |

## Bounds

- No build worker: the OBS stack omits it (privileged container;
  see `tests/live/README.md`), so build-result legs stay unproven
  here. Filing, branching, and request legs are the covered
  surface, including the scmsync bridge route below.
- `consumer-home` is a plain project, not a `home:<user>` branch
  project, and the seed request files `--without-cleanup`: accepting
  it does not delete the seed source. A consumer proving cleanup
  semantics branches its own home project on the instance.
- A git-backed package `consumer-devel/consumer-pkg-git` is seeded
  from the Gitea repo `geectl/consumer-pkg-git` (spec and `.changes`
  at 1.0, marker README), wired with `--scmsync` to the
  backend-facing Gitea base (`CONSUMER_HARNESS_SCMSYNC_BASE`,
  default `http://<gitea-container>:3000`). Seeding waits for
  `_scmsync.obsinfo` to carry the pushed head, so a completed `up`
  means the bridge sync landed; repo/package/files are
  marker-checked like the OBS fixture, and the env file carries
  `CONSUMER_HARNESS_GIT_PROJECT` / `_GIT_PACKAGE` / `_GIT_REPO` /
  `_GIT_HEAD`.
- First `up` is slow (OBS checkout plus frontend image build,
  minutes); later runs reuse both. Unit tests for the seed's
  validation and idempotency need no containers:
  `python3 -m unittest discover -s tests/consumer-harness -p "test_*.py"`.
