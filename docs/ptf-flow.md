# Program Temporary Fix (PTF) flow

A Program Temporary Fix delivers one specific fix for a certain version of
a program, without other additional patches, to fix a customer issue between
releases of maintenance updates. Technically a PTF is a source link: a project
in the `PTF:` namespace links a snapshot of the maintained product's update
repository, carries the fix, and builds the fixed package with a PTF release
number.

Source: the openSUSE wiki page [openSUSE:Build Service Concept Program
Temporary Fix](https://en.opensuse.org/openSUSE:Build_Service_Concept_Program_Temporary_Fix),
which defines the workflow and the release-numbering scheme. This page maps
each step of that workflow to a geectl leaf.

All mutations below dry-run by default; pass `--live` to perform them.

## Create a PTF in one command

```console
geectl ptf create <update-project> <package> --revision <rev> \
  --repository <release-repository> --arch <release-arch> --bug <bug-number> \
  --patch fix.patch --message 'Fix the problem (bsc#12345)' \
  --author 'Name <name@example.org>' --wait-secs 600 --live
```

`create` resolves the source pin and build counter, creates or verifies
`PTF:<bug-number>/<package>`, links with `cicount=copy`, and prepares the
patch and changelog in a temporary checkout. It runs precommit before
committing the changed files together, then reports the OBS build verdict.
The `standard` repository builds for `--arch` against the supplied release
repository. Without `--wait-secs`, the verdict is checked once and may be
pending. `--base-build` overrides detection.

The source must have one spec, one `.changes` file, and a simple
unconditional `%autosetup` that applies all declared patches. A target that
already has a different link, repository or source change is refused. After
a partial run, repeat the same command with the same pin and inputs to
reuse matching setup or check the already-uploaded build.

## 1. Create the project and package

Create a project in the PTF namespace, named after the bug number, and the
package the link lives in:

```console
geectl remote create-project --title "..." --description "..." PTF:<bug-number>
geectl remote create-package --title "..." --description "..." PTF:<bug-number> <package>
```

Who may create a project in the `PTF:` namespace is enforced server-side:
only maintainers of the PTF project in the internal buildservice may do so.
Additional persons can be granted write access to the created project later
(`remote set-project-meta --add-person LOGIN:ROLE`, or
`request file-add-role`).

## 2. Link the maintained update repository, pinned at a revision

Link a snapshot of the maintained product's update repository into the PTF
package, pinned at the source revision, with `cicount` set to `copy`:

```console
geectl branch link-package --source-project <update-project> --source-package <package> \
  --target-project PTF:<bug-number> --target-package <package> \
  --revision <rev> --cicount copy
```

A fixed-revision link is the default policy: the PTF stays on the snapshot
it was built against. Omit `--revision` for a moving-target PTF, which
rebuilds automatically when a new maintenance update lands, unless the patch
no longer applies.

## 3. Rewrite the Release tag

After checking out the linked package, set its spec's Release tag:

```console
geectl ptf set-release <DIR> --bug <bug-number> --release-project <update-project> \
  --repository <release-repository> --arch <release-arch> --live
```

Detection reads metadata for the released source RPM and its originating OBS build history.
It takes the checkout's pinned file-name-to-MD5 manifest, not a source tree:
the manifest's entries must match that build's sources, and the RPM Release
must agree with the original build counter. The RPM's DISTURL supplies the
origin coordinates (project, repository, digest, package); its authority is
an OBS name, not a URL to connect to, and every lookup runs against the
selected OBS instance. Specify that counter directly
when the evidence is missing or ambiguous:

```console
geectl ptf set-release <DIR> --bug <bug-number> --base-build 3 --live
```

The resulting tag is `Release: <CI_CNT>.3.PTF.<bug-number>.0`.

`<CI_CNT>` is a literal macro, expanded at build time from the link's
cicount. `3` is the original build number of the source package, `<bug-number>`
is the bug number, and `0` is the sequence number of the PTF. The scheme
makes it easy to tell an installed PTF apart, keeps it from affecting the
installation of new maintenance updates, and lets newer maintenance updates
obsolete installed PTFs.

## 4. Create the patch and verify locally

Author the fix in the working copy, then verify it with the local build
(which runs the precommit gate first) or the standalone precommit gate:

```console
geectl local-build build <DIR> --project PTF:<bug-number> --repository standard
geectl local-build precommit <DIR>
```

## 5. Commit and upload

```console
geectl commit -m "..."
geectl remote upload-file --from <FILE> PTF:<bug-number> <package> <FILE>
```

One file per upload call.

## 6. Judge the build

```console
geectl build results PTF:<bug-number> --package <package>
geectl build verdict PTF:<bug-number> <package>
```

The build result is delivered to the customer once the build succeeds.
