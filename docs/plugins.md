# Plugins

A plugin is an external executable that calls typed geectl
operations through the host process. There is no raw or arbitrary
OBS API operation, for plugins or on the CLI: every operation a
plugin can call is a named, typed entry in the registry
(`geectl plugin operations`), executed by the host through the
same library code the CLI leaves use.

## Trust model

- Credentials never reach a plugin. The host resolves OBS
  credentials strictly before spawning anything (a missing
  credential fails the run without executing plugin code), keeps
  them in its own process, and builds the plugin environment from
  an allowlist (`PATH`, `HOME`, locale, terminal, temp dir, and
  the Windows process basics) plus the non-secret
  `GEECTL_PLUGIN_*` facts below. No `GEECTL_*` credential
  variable — plain, per-instance alias, or `_FILE` variant — is
  inherited, and `--env NAME` passthrough refuses
  credential-shaped names, and a passthrough name that is unset
  in the host environment is refused rather than silently
  absent. The `.env` opt-in variable is not inherited either, so
  a plugin that shells out to `geectl` gets no credentials from
  the working directory.
- Capability scoping is per run. `--allow` grants the `read`
  class, the `write` class, or exact operation names; without
  any `--allow` the grant is the read operations. A call outside
  the grant is refused with a typed error envelope and audited;
  it never executes. The grant is operation-level: granting
  `request.accept` grants its typed parameters, `force`
  included.
- Dry-run is the host's, not the plugin's. Write operations
  mutate only under the global `--live`. Without it the library
  records the plan, and the result envelope carries
  `"dry_run": true` and the plan lines for that call. A write
  therefore needs two independent grants: the capability and
  `--live`.
- Every call is audited. The run payload carries one `audit`
  record per attempted call (`seq`, `op`, `capability`,
  `outcome` of `ok` / `refused` / `error`, `dry_run`), and the
  debug channel prints the same decisions as they happen.
- A plugin is local code the user chose to run, with the user's
  filesystem access. The grant scopes what the host will do for
  it; it is not a sandbox. Run only trusted plugins.

## Discovery and invocation

```sh
geectl plugin list                 # geectl-<name> executables on PATH
geectl plugin operations           # the typed operation registry
geectl plugin run <name> [--allow CAP]... [--env NAME]... -- [args...]
geectl --live plugin run <name> --allow write -- [args...]
```

`run` resolves `geectl-<name>` on `PATH` (first executable
match); `--path <exe>` names the executable directly, for
development. Plugin names are lowercase letters, digits, and
hyphens. `--timeout-secs` (default 300) bounds the whole run and
`--max-calls` (default 256) bounds typed calls; both are
enforced by the host, which kills a plugin that overruns.
Protocol lines are bounded at 1 MiB in each direction.

The plugin environment carries `GEECTL_PLUGIN_NAME`,
`GEECTL_PLUGIN_PROTOCOL`, `GEECTL_PLUGIN_LIVE` (`0` or `1`),
and `GEECTL_PLUGIN_CAPABILITIES` (the granted operation names,
comma-separated), in addition to the allowlist and any `--env`
passthrough. Plugin arguments arrive as argv after `--` and in
the hello line.

## Protocol

JSON lines. The plugin writes protocol lines to its stdout and
reads host lines from its stdin; anything on its stderr is
forwarded to the host's stderr, prefixed `plugin <name>: ` with
terminal controls stripped, so diagnostics cannot impersonate
host output.

1. Host to plugin, first line:

   ```json
   {"type":"hello","protocol":1,"plugin":"demo","live":false,
    "capabilities":["remote.list-projects"],"args":[]}
   ```

2. Plugin to host, first line. `capabilities` optionally names
   the operations the plugin intends to call; an intended
   operation outside the grant refuses the run before any call
   executes. A protocol version other than the host's refuses
   the run.

   ```json
   {"type":"ready","protocol":1,"capabilities":["remote.list-projects"]}
   ```

3. Plugin to host, per call. `id` is a string or number, unique
   within the run, echoed in the result. `params` is the typed
   parameter object for the operation; unknown fields are
   refused.

   ```json
   {"type":"call","id":1,"op":"remote.list-packages",
    "params":{"project":"openSUSE:Factory"}}
   ```

4. Host to plugin, per call. Success carries the typed result,
   whether the call ran dry, and the dry-run plan lines it
   recorded. Failure carries the same structured error object
   the CLI payload uses (`code`, `message`, `context`,
   `remediation`); refusals (unknown operation, outside the
   grant, duplicate id, call bound) are failures of this shape,
   and the plugin may continue.

   ```json
   {"type":"result","id":1,"ok":true,
    "result":{"project":"openSUSE:Factory","packages":["vim"]},
    "dry_run":false,"plan":[]}
   {"type":"result","id":2,"ok":false,
    "error":{"code":"invalid_input","message":"...","context":"..."}}
   ```

5. Plugin to host, last line. `result` is any JSON value; it
   lands in the run payload unchanged. Closing stdout without a
   `done` line ends the run with a `null` result.

   ```json
   {"type":"done","result":{"checked":12}}
   ```

A malformed line, an unknown message type, or a call without an
operation name is a protocol violation: the host kills the
plugin and fails the run. A plugin that exits non-zero still
returns the run payload (audit included) with process exit code
1; a clean exit returns 0.

## Operations

`geectl plugin operations` is the registry: name, capability
class, summary, and parameter names (`?` marks an optional
parameter). Read operations cover project/package listing and
files, package and project meta, devel resolution, maintainers,
search, person lookup, request read and history, service list
and state, and build status and results. Write operations cover
filing, accepting, declining, and revoking submit requests,
request comments, service trigger, and build
rebuild/restart/abort.

A missing typed operation is added to the registry as a typed
host operation over the library, with its capability class and
parameter shape — never as a raw-request escape hatch.
