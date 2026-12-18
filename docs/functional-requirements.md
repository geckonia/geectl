# Functional requirements

**FR0:** An agent can manage an openSUSE package through OBS, Git/Gitea or a
combination of the two, from source selection to a reported outcome.

The unit of analysis is an operation family. The [CLI reference](cli.md)
lists individual commands and flags. The [design matrices](axiomatic-design.md)
use the same FR identifiers. An operation can satisfy several requirements.

## Customer needs

| Agent need | Requirements |
| --- | --- |
| Invoke an operation unattended against the intended instance | FR1, FR2 |
| Locate and inspect package sources across backends | FR3, FR4 |
| Edit, synchronize and recover local work | FR5 |
| Check a change and preview its effects before publication | FR6, FR7 |
| Deliver, review and maintain a package | FR8 |
| Interpret the result and decide what to do next | FR9, FR10, FR11 |

## Observable outcomes

| ID | Required outcome | Operation surface and acceptance evidence |
| --- | --- | --- |
| FR1 | Identify the operation and its inputs without prompting. | The native command grammar accepts supported arguments and reports missing required input. `version` and help work without package context. The `osc` entry translates its supported invocations into native steps. |
| FR2 | Select the intended endpoint and applicable identity. | `config` shows effective settings and their sources, initializes configuration and supports `import-oscrc`. An instance alias selects the corresponding credentials. Remote operations require credentials even for previews; the devel-packages index fetch authenticates with the Gitea token. |
| FR3 | Resolve a package, revision or request to its authoritative target. | `remote package-scmsync`, `checkout`, `gitea` and `pull-request` distinguish native sources, repositories, branches, pins and request handles. Checkout rejects a Git SHA for an OBS-native source and an OBS revision number for a Git source. |
| FR4 | Inspect a specified remote object. | `remote`, `build`, `service`, `request`, `pull-request`, `person`, `gitea`, `maintenance` and `prjconf` expose source, metadata, build, service, review, membership and project state. A revision-specific file listing uses the requested revision. |
| FR5 | Maintain an editable checkout and preserve recoverable work. | `checkout`, `checkout-pr` and `adopt` establish a base. `status`, `diff`, `add`, `rm` and `addremove` expose or change staged and unstaged work. `update`, `pull` and `resolve` incorporate changes or surface conflicts; a stopped update supports continuation or abort. |
| FR6 | Prepare a candidate and determine its fitness for submission. | `changelog` generates and validates entries. `check`, source services, `local-build`, remote build results and forward checks expose findings or build outcomes. A generated incomplete entry fails validation. A service can change the candidate before publication. |
| FR7 | Distinguish planned effects from permitted writes. | Native dry-run reports intended actions without applying the planned mutation. Discovery reads can occur. A live request still has to pass operation-specific guards. A dry-run checkout lists the intended clone or downloads without creating the checkout. |
| FR8 | Apply an authorized lifecycle change to the intended destination. | `branch`, `remote`, `gitea`, `commit` and `push` create or publish sources. `request` and `pull-request` submit, review and change state. `maintenance` and `ptf` handle maintenance and temporary fixes. `meta`, `prjconf`, `service` and `build` control metadata, configuration, services and builds. An outdated OBS base blocks commit. |
| FR9 | Distinguish success, failure and remediation programmatically. | The native CLI delivers the result separately from diagnostics. An error has a kind, code, message, remediation and exit code. Text presentation is available without changing the requested operation. |
| FR10 | Recover from eligible failures and reconcile uncertain changes. | Transport retries are method-specific. For an OBS request state change, a read-back confirming the target after a failed POST completes the operation without another POST. A deterministic refusal ends the attempt. |
| FR11 | Limit waiting and resource use. | HTTP requests have bounded timeouts and capped reads where applicable. Retry loops have operation-specific stopping rules. Local builds support cache eviction and cleanup. An OBS state-change retry budget limits the decision to retry, not total elapsed time. |

## Constraints

| Scope | Constraint | Contract |
| --- | --- | --- |
| Invocation | No interactive fallback. The library and CLI share operation logic. | [Architecture](architecture.md) |
| Configuration | Explicit settings take precedence over environment, file settings and defaults. Credential sources and service instances are scoped separately. TLS verification stays enabled. | [Design choices](design-choices.md) |
| Mutation | Native mutations default to planning; `--live` opts into execution. The `osc` entry defaults to live execution and supports `--dry-run`. | [CLI](cli.md) |
| Output | Native JSON default, optional text, result on stdout, diagnostics on stderr. The `osc` entry uses text. | [Output](cli-output-design.md) |
| State | Shared writes require isolation; checkout records preserve the association with the instance and base. | [Working copy](working-copy-design.md), [local build](local-build-design.md) |

## Regression evidence

Representative in-source tests. Each name is a filter for `cargo test --locked --lib <name>`.

| Requirement | Source | Test |
| --- | --- | --- |
| FR1 | [cli.rs](../src/cli.rs) | `commit_accepts_require_clean_worktree` |
| FR2 | [auth.rs](../src/auth.rs) | `instance_flag_resolves_the_alias_gitea_token` |
| FR3 | [working_copy.rs](../src/working_copy.rs) | `checkout_git_clones_from_obsinfo_when_meta_has_no_scmsync` |
| FR4 | [obs/remote.rs](../src/obs/remote.rs) | `list_files_at_revision_passes_rev` |
| FR5 | [working_copy.rs](../src/working_copy.rs) | `update_continue_finishes_a_stopped_rebase` |
| FR6 | [obs/request.rs](../src/obs/request.rs) | `forward_request_refuses_a_new_dep_missing_from_factory` |
| FR7 | [working_copy.rs](../src/working_copy.rs) | `checkout_project_dry_run_plans_each_package_and_writes_nothing` |
| FR8 | [working_copy.rs](../src/working_copy.rs) | `commit_obs_refuses_an_outdated_base` |
| FR9 | [error.rs](../src/error.rs) | `exit_codes_are_distinct` |
| FR10 | [obs/request.rs](../src/obs/request.rs) | `change_state_post_timeout_with_confirmed_read_back_returns_success` |
| FR11 | [http.rs](../src/http.rs) | `get_with_a_server_that_never_answers_fails_as_a_timeout` |
