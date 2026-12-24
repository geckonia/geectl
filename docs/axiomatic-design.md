# Axiomatic design

**The matrix is block lower-triangular.** With the pairings below, the OBS
request recovery and waiting-time block cannot be made lower-triangular by
reordering. Checkout discovery and planning admit a one-way ordering.

## Scope and pairing

The [functional requirements](functional-requirements.md) describe agent
outcomes. A design parameter (DP) is a choice that affects an outcome, not
necessarily a module. The matrix records direct influences for the named
decisions. Each decision takes its upstream inputs as given. For example,
changing the spelling of an instance flag affects selection, but once the
endpoint and identity are fixed, spelling does not affect a file listing.

The family view combines paths: an entry needs one concrete witness, not
every command in the family. The timing parameters refer specifically to
OBS request state changes. The matrix does not measure every flag, transport
or performance characteristic of the executable.

| Pair | Design parameter | Implementation |
| --- | --- | --- |
| FR1 / DP1 | Native grammar and compatibility translation | [Cli, Command](../src/cli.rs), [osc shim](../src/osc_shim.rs), [real_main_osc](../src/cli_dispatch.rs) |
| FR2 / DP2 | Endpoint precedence and instance-specific identity selection | [effective_config](../src/config.rs), [credential selection](../src/auth.rs), [obs_client](../src/cli_working_copy.rs) |
| FR3 / DP3 | Source selection, revision compatibility and handle interpretation | [package_scmsync_with_obsinfo](../src/obs/remote.rs), [checkout](../src/working_copy.rs), [request handles](../src/pull_request_handle.rs) |
| FR4 / DP4 | Reads and decoding for an already addressed object, including discovery data | [list_files and scmsync_from_obsinfo](../src/obs/remote.rs), [build results](../src/obs/build.rs), [Gitea reads](../src/gitea.rs) |
| FR5 / DP5 | Git base, index, worktree and pending transition records | [checkout records](../src/checkout_record.rs), [update and resolve](../src/working_copy.rs) |
| FR6 / DP6 | Candidate preparation, validation rules and build checks | [validate](../crates/opensuse-source-validator/src/changelog/validate.rs), [forward_check](../src/obs/forward_check.rs), [build](../src/local_build.rs), [run_pre_push_gate](../src/working_copy.rs) |
| FR7 / DP7 | Plan versus execute decision and target guards | [DryRun::allow](../src/obs/types.rs), [target refusals](../src/obs/maintenance.rs) |
| FR8 / DP8 | Backend write protocol and state transition | [commit_obs and commit_git](../src/working_copy.rs), [change_state](../src/obs/request.rs), [pull requests](../src/pull_request.rs), [maintenance](../src/obs/maintenance.rs) |
| FR9 / DP9 | Result presentation, error identity, stream and exit mapping | [cli_dispatch](../src/cli_dispatch.rs), [output](../src/output.rs), [error store](../src/error.rs), [diagnostics](../src/debug.rs) |
| FR10 / DP10 | Eligible retries, confirmation by read-back and spacing of attempts | [post_changestate_with_retry](../src/obs/request.rs), [transport retry policy](../src/http.rs) |
| FR11 / DP11 | Retry admission budget, request timeouts and resource limits | [change_state](../src/obs/request.rs), [HTTP limits](../src/http.rs), [cache eviction](local-build-design.md) |

## Independence Axiom

`X` in row `i`, column `j` means varying DPj can change the observed FRi
outcome with other parameters fixed. `.` means no direct influence modeled
at this boundary. A call, import or shared file alone does not establish an
entry. Rows and columns use the same ordering of pairs.

```text
       DP1 DP2 DP4 DP3 DP5 DP6 DP7 DP10 DP11 DP8 DP9
FR1     X   .   .   .   .   .   .    .    .   .   .
FR2     X   X   .   .   .   .   .    .    .   .   .
FR4     .   X   X   .   .   .   .    .    .   .   .
FR3     .   .   X   X   .   .   .    .    .   .   .
FR5     .   .   X   X   X   .   .    .    .   .   .
FR6     .   .   X   .   X   X   .    .    .   .   .
FR7     X   X   X   X   X   .   X    .    .   .   .
FR10    .   .   .   .   .   .   .    X    X   .   .
FR11    .   .   .   .   .   .   .    X    X   .   .
FR8     .   X   X   X   X   X   X    X    X   X   .
FR9     X   .   .   .   .   .   .    .    .   .   X
```

### Evidence for off-diagonal entries

The pairing table supplies the diagonal. Each row below identifies the
additional decisions that affect the outcome.

| Row | Other DPs | Observable effect |
| --- | --- | --- |
| FR2 | DP1 | The parsed `--instance` selects the alias supplied to endpoint and credential resolution. |
| FR4 | DP2 | The selected instance determines the authenticated source of metadata and obsinfo. `package_scmsync_with_obsinfo_reads_authenticated` checks the read route. |
| FR3 | DP4 | An absent, usable or unusable `_scmsync.obsinfo` changes the checkout decision when metadata lacks a URL. |
| FR5 | DP4, DP3 | The OBS listing determines the files and base revision. The resolved source selects a synthesized repository or clone and determines which revision can be checked out. This row measures the resulting local representation given permission to write. |
| FR6 | DP4, DP5 | Forward checks use remote package evidence. The staged candidate and base determine the change evaluated by the commit gate. `commit_obs_refuses_a_violating_changes_entry` exercises the gate. |
| FR7 | DP1, DP2, DP4, DP3, DP5 | The entry point supplies the live default. Missing credentials block a remote preview. Checkout previews depend on the listing and the clone/download decision. The recorded backend and pull-request identity affect the commit guard and plan. |
| FR10 | DP11 | The budget can exclude the attempt that would succeed. |
| FR11 | DP10 | Retry spacing changes elapsed failure time even with a fixed budget. |
| FR8 | DP2, DP4, DP3, DP5 | A live state change requires credentials. OBS commit compares remote state with the base. The selected target and recorded backend determine the destination and protocol; the index determines published content. |
| FR8 | DP6, DP7, DP10, DP11 | A failed gate or dry-run blocks publication. Retry eligibility and remaining budget determine whether another state-change POST can reach the server. |
| FR9 | DP1 | The native format selection and the shim's text mode affect presentation of a given result. |

For each off-diagonal `X`, draw an edge from pair `j` to pair `i`.
The strongly connected components in one topological order are
`{1}, {2}, {4}, {3}, {5}, {6}, {7}, {10,11}, {8}, {9}`.
Only `{10,11}` has more than one member. This ordering describes design
dependencies, not an invocation sequence.

### Checkout: discovery and planning

[Checkout](../src/working_copy.rs) reads metadata, resolves the source,
checks the revision and then calls `DryRun::allow`. For fixed inputs,
credentials and available remote data:

| Outcome | Discovery reads | Source rules | Execution mode |
| --- | --- | --- | --- |
| Observe source evidence | X | . | . |
| Choose source and accept or refuse revision | X | X | . |
| Describe or materialize the selected checkout | X | X | X |

`discover_scmsync` supplies checkout and adoption with the same source
evidence. Checkout selects the requested SHA once for both the preview
and the live clone. The discovery read has an explicit OBS address before
the source backend is known. The later clone or download is a different operation. The plan
can name a SHA without cloning to verify it. A plan is not evidence that
all live preconditions hold.

[Source resolution](../src/obs/remote.rs) distinguishes two consumers:
with no metadata URL, `package_scmsync_with_obsinfo` rejects an `Unusable`
observation, while `package_scmsync_for_forward` maps it to `None`. A
shared read does not imply identical selection rules.

### Working copy: recovery and publication

For [continuation](working-copy-design.md#recovery-decisions), the working
copy supplies independent observations of conflicts, rebase progress and a
parked target. With a fixed checkout and command, `resolution_inputs`
checks for unresolved markers. `plan_resolution` records the steps and
returns the decision used by the [CLI](../src/cli_working_copy.rs) without
a second Git query for the summary.

| Outcome | State observation | Continuation rules | Rendering |
| --- | --- | --- | --- |
| Identify pending work | X | . | . |
| Determine the permitted next steps | X | X | . |
| Report steps and summary | X | X | X |

For a live [commit](working-copy-design.md#commit-protocol), the service
gate can modify the staged content. The candidate is therefore measured
**after** service execution. A preview of the initial index cannot certify
the final candidate. For fixed target, credentials and execution mode:

| Outcome | Candidate preparation | Validation and snapshot | Publication protocol |
| --- | --- | --- | --- |
| Establish the staged candidate | X | . | . |
| Accept or refuse the candidate | X | X | . |
| Publish the accepted content | X | X | X |

`run_commit_gates` returns the OBS entries together with the staged paths
and input snapshot. Git uses the checked index and checks the resulting
commits before push. An OBS `commitfilelist` validation request can itself
create a revision, so it belongs to publication, not local validation.

### Preview and execution evidence

These regression tests exercise operation-specific boundaries. Planning
can require remote reads; a refusal or an empty plan is distinct from a
successful write.

| Boundary | Test |
| --- | --- |
| Checkout revision in a plan | [checkout_git_dry_run_plan_names_the_pin](../src/working_copy.rs) |
| Branch and copy guards | [copy_package_to_instance_dry_run_records_plan_and_reads_only_the_guard](../src/obs/branch.rs) |
| Forward target resolution | [forward_request_dry_run_resolves_the_hop_without_filing](../src/obs/request.rs) |
| Review against a specific head | [approve_gitea_with_commit_dry_run_reads_the_head_but_posts_nothing](../src/pull_request.rs) |
| Maintenance incident | [create_incident_dry_run_returns_none_and_touches_nothing](../src/obs/maintenance.rs) |
| Metadata snapshot | [set_project_meta_from_snapshot_dry_run_plans_the_skip_from_the_same_snapshot](../src/obs/meta.rs) |
| Re-staging after validation | [commit_snapshot_detects_a_restaged_file](../src/working_copy.rs) |
| Aborting a moved pin | [update_abort_drops_a_moved_pin](../src/working_copy.rs) |
| Read-only recovery in JSON and text, with and without debug | [update_continue_preview_preserves_the_parked_target_across_output_modes](../tests/cli.rs) |

### OBS state change: retry timing

For a retryable POST failure, [post_changestate_with_retry](../src/obs/request.rs)
reads the request back. A confirmed target ends the operation. A network
error on both legs fails fast. A retry requires more than 500 ms remaining
after read-back and a wake-up strictly before the deadline. Otherwise the
helper returns the POST error. `change_state` supplies a 60 s admission
budget. An admitted POST and its read-back can finish after the deadline.

| Outcome | Attempt spacing | Retry budget |
| --- | --- | --- |
| FR10: reach a successful attempt after transient failures | X | X |
| FR11: elapsed time until persistent failure is returned | X | X |

`change_state_refuses_retry_when_delay_exceeds_remaining_budget` asserts
one POST and one read-back for a 400 ms budget and a 500 ms delay.
`change_state_retries_server_error_then_succeeds` covers
successful recovery. `change_state_transport_failure_on_post_and_read_fails_fast`
covers the two-network-error exception.

The following sensitivity example uses the loop's decision rule with
negligible request time, inconclusive reads and no scheduling delay. It
is a calculation, not measured latency. The recovery column assumes the
first two POSTs fail and the third succeeds. The last column assumes all fail.

| Spacing | Budget | Third POST reached | Persistent failure returned at |
| --- | --- | --- | --- |
| 500 ms | 800 ms | No | 500 ms |
| 300 ms | 800 ms | Yes | 600 ms |
| 500 ms | 1200 ms | Yes | 1000 ms |

Varying either parameter alone changes both outcomes. The full two-by-two
block survives any row or column permutation. The admission rule holds for
every spacing even though the actual time to return a failure varies.

If the measured requirement is instead **no retry admitted at or after
the deadline**, its satisfaction depends on deadline enforcement alone.
That narrower matrix is lower-triangular:

| Outcome | Admission rule and budget | Attempt spacing |
| --- | --- | --- |
| Respect the admission deadline | X | . |
| Recover within the available window | X | X |

The family matrix measures elapsed failure time, so this narrower result
does not remove its coupled block.

## Information Axiom

For specified acceptance ranges and workload, information content is
`-log2 P(all required outcomes fall within their ranges)`. For the timing
block the relevant event is successful recovery **and** completion within
the selected time range on the same trial. Multiplying the marginal rates
requires independence. Fixture pass counts do not estimate the joint
probability under a service failure distribution.
