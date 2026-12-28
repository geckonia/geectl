# Spec corpus

Real-world-shaped spec files used as a regression corpus for
the document model: every file must parse with exact line,
span, tag, section, conditional, comment-block, and
macro-span invariants (see `../corpus.rs`).

The `.spec` files are copied as-is from the spec-cleaner
project's `tests/in` fixtures at commit `99f5262`
(<https://github.com/rpm-software-management/spec-cleaner>).
They are a snapshot owned by this crate now: there is no
sync with spec-cleaner, and local edits or additions are
welcome when they pin model behaviour; a fixture that
legitimately exercises an inexact-context path needs a
per-fixture exception in the harness, not a weaker
corpus-wide assertion.

Copyright (c) 2013, SUSE LINUX Products GmbH, Nuernberg,
Germany. The fixtures are redistributed under the
BSD 3-Clause licence; the full copyright notice, conditions,
and disclaimer are in `LICENSE.spec-cleaner` beside them.
Neither the name of SUSE LINUX Products GmbH nor the names
of its contributors are used to endorse or promote this
crate.
