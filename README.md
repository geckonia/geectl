<img src="https://raw.githubusercontent.com/geckonia/geectl/main/docs/assets/logo.svg"
     align="right" width="130" alt="geectl logo">

# geectl

**Geeko Controller — a CLI for openSUSE packaging workflows.**

geectl drives openSUSE packaging workflows from the command line, built for
automation and scripting, with human-readable text output via `--format text`.
One operation surface covers the OBS and Git workflows, hiding the
backend choice.

## Usage

See [docs/cli.md](docs/cli.md) for the command reference with real
`--help` output.

See [docs/git-flow.md](docs/git-flow.md) for the flow diagrams and
command sequences.

[![test](https://github.com/geckonia/geectl/actions/workflows/test.yml/badge.svg)](https://github.com/geckonia/geectl/actions/workflows/test.yml)
[![maintenance](https://github.com/geckonia/geectl/actions/workflows/maintenance.yml/badge.svg)](https://github.com/geckonia/geectl/actions/workflows/maintenance.yml)
[![CodeQL](https://github.com/geckonia/geectl/actions/workflows/codeql.yml/badge.svg)](https://github.com/geckonia/geectl/actions/workflows/codeql.yml)

## Scope gate

Every feature or PR request must answer **"how does an agent use this
functionality?"** No agent use case, no implementation. The full scope is not enumerated
upfront; the gate does the work. There is no 1:1 parity goal with anything:
only the parts needed for management and processing as agents.

- **Both backends, one surface.** The operations the packaging skill needs,
  against the OBS and Git workflows, so the agent does not have to know
  whether it is talking to OBS directly or via git.

## How it differs from osc

geectl is not osc with a new name: one noun per operation family,
explicit flags instead of positionals, no working-copy inference,
JSON by default with opt-in text, and dry-run by default for
mutations. The full list of deliberate deviations, with reasons, is
[docs/cli-swaps.md](docs/cli-swaps.md).

## What geectl guarantees

- **Non-interactive is the only mode.** No prompts, no editor, no pager.
  Missing required input fails fast with a structured error naming the
  missing flag.
- **Stdout is only the result payload** (JSON by default, one uniform
  `--format` across every command). Every diagnostic, warning, and error
  goes to stderr. Verbosity never changes stdout content.
- **Structured errors, one error store.** Every error kind has a code,
  message, remediation, and exit code, defined in one place
  (`src/error.rs`). Agents can distinguish not-found, auth-failed,
  server-error, and invalid-input programmatically.
- **Bounded timeouts on every request.** No unbounded request anywhere.
- **Credentials from environment variables (or a `.env` file in the
  working directory — see below) or mounted secret files only.**
  Never in a config file, never prompted, never logged. There is no
  plaintext fallback and no obfuscation option.
- **No option to disable TLS verification.** Ever.

See [docs/design-choices.md](docs/design-choices.md) for the rationale
behind these guarantees. See
[docs/architecture.md](docs/architecture.md) for the crate layout.

## Authentication

**SSH Signature auth is the preferred OBS credential, including
against api.opensuse.org.** Set `GEECTL_OBS_USERNAME` +
`GEECTL_OBS_SSH_KEY`: geectl signs the server's `Signature`
challenge as osc does, and no password crosses the wire. For
api.opensuse.org, register the public key in SUSE ID at
id.suse.com under Settings → Credentials → Keys — not on the OBS
profile, and not on src.opensuse.org (keys registered there
authenticate git/Gitea operations, not the OBS API). Other
instances register the public key server-side as that instance
requires. Basic (username + password) is a fallback only and is
refused for api.opensuse.org, which rejects password auth:
a password source beside an SSH key for the same instance is
refused, so unset the password when the key is configured, and
`config show` warns when Basic is the resolved credential.
`GEECTL_OBS_APIKEY` is sent as `Authorization: Bearer`, which
api.opensuse.org still rejects: OBS tokens are trigger-scoped
only, not a general API credential; Bearer serves instances
supporting it.

Credentials come from environment variables or mounted secret files
only — never from a config file, never prompted, never logged.

| Service | Credential | Variables |
| ------- | ---------- | --------- |
| OBS | username + SSH key (Signature auth, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); username + password (Basic auth, fallback only, never beside the SSH key); API token (Bearer) only on instances supporting it — api.opensuse.org rejects Bearer | `GEECTL_OBS_USERNAME` + `GEECTL_OBS_SSH_KEY`; or `GEECTL_OBS_USERNAME` + `GEECTL_OBS_PASSWORD` (or `GEECTL_OBS_PASSWORD_FILE`) as a fallback only; `GEECTL_OBS_APIKEY` or `GEECTL_OBS_APIKEY_FILE` only on instances supporting Bearer |
| Gitea | API token (Bearer) | `GEECTL_GITEA_TOKEN`, or `GEECTL_GITEA_TOKEN_FILE` — per instance, `GEECTL_GITEA_TOKEN_<ALIAS>` (see below) |
| Gitea | SSH private key (git operations) | `GEECTL_GITEA_SSH_KEY` |

The `*_FILE` variables name a file whose whole content is the secret
(trailing newlines are trimmed); they are how a mounted secret (e.g.
a container secret) is used. On Unix the file must not be readable
by group or others (mode 0600 or stricter, like the SSH key and the
`.env` file); a looser mode is a config error naming the file and
the `chmod 600` fix, so a mounted secret needs a restrictive mode
(e.g. a Kubernetes secret volume with `defaultMode: 0600`). Child
processes geectl spawns (`git`, `ssh`, `podman`, `tar`, scheduler
commands) do not inherit the credential variables, and `git` runs
with credential helpers and askpass disabled: credentials reach a
child only where geectl hands them over explicitly (the scoped
token header for a git transport). Setting both a variable and its `_FILE`
form is an error, as is a half-configured pair with no token set
for the same instance. For a Basic pair, both cases apply only when
no token is set, since a set token short-circuits Basic validation.
An SSH key takes precedence over a token and a Basic pair for the
same instance, and a token over a Basic pair; a password source
beside an SSH key is refused outright, never silently preferred,
ignored, or fallen back to — unset the password to use the key,
or unset the key to use Basic as a fallback only. A 401 on the
winning credential fails closed instead of falling back to the
next one. A malformed value fails at startup as a config error
naming the variable, never the value — except a malformed
lower-precedence credential, which is ignored when a
higher-precedence one is set for the same instance: a malformed
token under an SSH key, and a malformed Basic pair under a token.

`GEECTL_OBS_SSH_KEY` names an SSH private key file, a public key
file whose private half an ssh-agent holds (`SSH_AUTH_SOCK`), or
a `SHA256:` fingerprint naming an agent-held key; the public key
must be registered server-side on an instance that challenges
Signature auth — for api.opensuse.org, in SUSE ID at id.suse.com
under Settings → Credentials → Keys, not on the OBS profile. A
private key file must
be a regular file (not a symlink) with mode 0600 or stricter on
Unix. Signing runs OpenSSH `ssh-keygen`, so an encrypted
private key file is never prompted for — load it into an agent
instead. Prompt suppression is Unix-only: on Windows an encrypted
key file, an agent confirm-required key, or a security-key PIN
prompt is not suppressed, and signing fails closed at the 60-second
signing timeout instead of at once. Signature auth is
challenge-response, as in osc: the first request to an origin in a
process goes unsigned, the server's 401 Signature challenge is
answered once signed, the
realm is remembered for the process, and later requests sign
proactively. A server that answers the unsigned first request
without a signable challenge — including a success served
anonymously — is refused with an authentication error: the
credential was never presented, so the answer cannot be the
authenticated view.

The session-cookie jar is kept, demoted behind SSH: an OBS
session cookie from a Signature-authenticated (preferred) or
Basic-authenticated (fallback only) response is reused instead
of the `Authorization` header for the same origin and login
within one process, and dropped with one credential retry on a
401. The cookie caches a session the credential established; it
never substitutes for configuring the SSH key. Persisting it across processes is opt-in with
`GEECTL_OBS_SESSION_COOKIE=1` (a 0600 file per origin and login
under `$XDG_STATE_HOME/geectl/session-cookies/`); the password
itself is never stored.

A credential the server rejects with 401 is not presented
again: the first 401 trips a per-credential, per-origin
circuit breaker, persisted for one hour in a 0600 file under
`$XDG_STATE_HOME/geectl/auth-breaker/` (default
`~/.local/state/geectl/auth-breaker/`), and later requests
carrying that credential are refused locally without reaching
the server — repeated failed logins lock the account. No
credential value is stored: the file is named by a salted
fingerprint of the credential. Fixing the credential probes
at once (a changed credential is a different fingerprint), the
cooldown expiring probes once, and a successful request
clears the trip. A 403 (permission denied with accepted
credentials) and a proxy 407 never trip the breaker.

A `.env` file in the working directory supplies the same variables, when the run opts in with `GEECTL_DOTENV=1` in the real process environment:
geectl loads it at startup and merges it into the environment, with a
real environment variable winning over the same key in the file. Only
`GEECTL_*` keys are honoured, so a project `.env` meant for other tools
cannot change geectl behaviour. A key starting with `GEEC` that is not
a valid `GEECTL_*` key, or a `GEECTL_*` key with anything but ASCII
letters, digits, or `_` after the prefix, is a typo for a geectl
variable and fails as a config error rather than being silently
ignored. The syntax is minimal — `KEY=value`, `#` comments, blank
lines, an optional `export` prefix followed by whitespace (a key glued to `export` is malformed), and
optional single or double quotes — with no variable interpolation and
no multi-line values. A duplicate key keeps its last value, and quoted
values are literal inside the quotes, with no escapes. The file must be
a regular file, at most 64 KiB, and not readable by group or others
(`chmod 600`) on Unix — on non-Unix the mode cannot be checked, and
the opt-in is the guard there. A missing file is fine, and so is a
file that carries no `GEECTL_*` keys, whatever its mode or syntax —
but an unreadable or malformed file that carries `GEECTL_*` keys
fails at startup as a config error naming the file (and the line,
for a malformed line), never the value. `--version` and `--help` print
and exit before the file is loaded, so they never fail on it.
`--debug` reports that a
`.env` file was loaded, never its values. Values from the file report
their source as `environment` in `config show`. No parent directory is
searched, and `.env.*` files are not loaded.

api.opensuse.org does not issue personal API tokens yet; the client
accepts one for instances supporting Bearer — against
api.opensuse.org a token login fails with a 401.

Credentials are stored per API URL: a second instance gets one line in
the config file's `[instances]` table (alias → URL) and its own
variables, with the alias uppercased — e.g. `[instances]
myinstance = "https://gitea.example.org"` takes
`GEECTL_GITEA_TOKEN_MYINSTANCE` (or
`GEECTL_GITEA_TOKEN_FILE_MYINSTANCE`). A call resolves its credentials
by the URL it talks to, so the default instance's token is never
forwarded to another instance; one configured URL keeps working
exactly as before. The alias `file` is reserved — it would collide
with the plain `GEECTL_GITEA_TOKEN_FILE` variable.

A private SSH key file must be mode 0600 or stricter; a
group/world-readable private key is a config error. A public key
file whose private half an ssh-agent holds, and a `SHA256:`
fingerprint naming an agent-held key, are accepted instead (see
`GEECTL_OBS_SSH_KEY` above).

The config file (`$XDG_CONFIG_HOME/geectl/config.toml`, default
`~/.config/geectl/config.toml`) holds endpoint URLs (`obs_url`,
`gitea_url`), the output-format default (`format`), named
instances (`[instances]`), the changelog identity (`[identity]`),
and local-build settings (`[build]`: cache directory and cap,
SELinux relabeling, the repo fallback URL, and the buildcrab
binary/distro/release). It never holds credentials: a
credential-shaped key in it is a refusal to run.
`config show` prints the effective URLs with their source and the
credential status (username only for Basic auth, never a secret
value; a Basic resolution carries a fallback-only warning naming
the preferred SSH form);
`config init` writes the template under `--live` (dry-run by default) and refuses to overwrite.

There is no keyring backend: it needs a platform secret service, which
only serves interactive use. Credentials come from environment variables
or mounted secrets. The `AuthProvider` trait is the seam a
keyring provider would plug into.

Credentials are only sent over `https://` (or to a loopback host for
tests). There is no option to disable TLS verification, ever.

## Build and test

```sh
cargo test --locked
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo deny check
```

The man pages and shell completions live in `man/` and `completions/`,
generated from the CLI definition by `cargo run --features gen --bin geectl-gen`
and checked in. The `assets-drift` CI job regenerates them and fails on any
difference, so a CLI change regenerates the assets in the same PR.

Requires any recent stable Rust toolchain. The binary is `geectl`; the library is also `geectl`,
so tools can link the same logic instead of shelling out.

```sh
cargo run -- version
cargo run -- --help
```

## Library example

Build a request URL through the one URL builder: path segments
and query values are encoded per context, and a non-https base
is refused:

```rust
use geectl::error::GeectlError;
use geectl::url::UrlBuilder;

fn main() -> Result<(), GeectlError> {
    let url = UrlBuilder::new("https://api.opensuse.org")?
        .segment("source")
        .segment("devel:tools")
        .segment("geectl")
        .query("view", "info+meta")
        .build();
    assert_eq!(
        url,
        "https://api.opensuse.org/source/devel:tools/geectl?view=info%2Bmeta"
    );
    // An http:// base is refused: credentials never ride cleartext.
    assert!(UrlBuilder::new("http://api.opensuse.org").is_err());
    Ok(())
}
```

## Live tests

Beyond the per-PR fixture tests, a `live` workflow runs live tests
against real (temporary) instances, on every pull request, on every
push to `main`, weekly on Mondays 06:00 UTC and on demand. It spins
up two OBS instances from the OBS project's own development
containers plus a disposable Gitea instance, runs the `live`,
`live_obs`, `live_cross_instance` and `e2e_flow` test targets and
the live-gated `cli_gitea` library tests against them, and tears
everything down. The assertions are on server state — what geectl
reads and files must reflect what the servers actually hold — which
is what catches drift as OBS and Gitea change underneath us. The
live Gitea tests (`tests/gitea.rs`) run separately in the per-PR
`test` job, against their own disposable instance.

The `live` job is a required status check: it gates PRs. The OBS
provisioning lives in `tests/live/` and the Gitea provisioning in
`tests/gitea/` (see their READMEs). Two further live jobs do not
gate PRs: `scmsync-live` (the Gitea↔OBS scmsync bridge harness,
weekly and on demand) and `local-build-live` (preserved-root chroot
tests against the real Leap projects, on pushes to `main`, weekly
and on demand — never on pull requests).

## Distribution

geectl is distributed as an OBS package with tagged releases, fetched via
zypper. Containers fetch the released version — no building random hashes.

Tagged releases also publish tarballs for Linux (x86_64, aarch64) and
Windows (x86_64) on the GitHub release page; unpack and put `geectl` on
`PATH`. There is no macOS tarball: on macOS, install from source with
`cargo install --git https://github.com/geckonia/geectl --locked geectl`
(the toolchain pin in `rust-toolchain.toml` is the supported Rust
version; `rust-version` in `Cargo.toml` moves with it, so older
toolchains are not supported).

Every tarball also carries the checked-in geectl man pages and shell
completions under `man/` and `completions/`, beside the binary.
The release tarballs also carry `opensuse-source-check`, the standalone
sibling binary: it runs the source validators over a local package
directory before submission, without geectl, an OBS client, or auth.
The Linux tarballs also carry `source_validator`, the OBS source
service entry over the same validators, with its man page and the
`source_validator.service` definition for installation under
`/usr/lib/obs/service/`.
See [crates/opensuse-source-validator/README.md](crates/opensuse-source-validator/README.md).

## Keeping dependencies fresh

The weekly `maintenance` workflow's freshness job FAILS on any
outdated dependency, any `cargo audit` advisory, any
`cargo deny check` failure, any unused dependency
(`cargo machete`), or a stale `Cargo.lock`. Dependabot (cargo +
github-actions, weekly, no grouping except the github/codeql-action init + analyze pair, limit 100, no auto-merge) proposes
the updates; the repo stays green by merging them promptly, not by
relaxing the checks.

## License

Apache-2.0. See [LICENSE](LICENSE).
