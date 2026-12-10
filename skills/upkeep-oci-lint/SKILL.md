---
name: upkeep-oci-lint
description: Check image pinning and Dockerfile mistakes offline with upkeep-oci and explain source-level remediation.
---

Use when asked to lint Dockerfiles or Compose image pinning. From the target
repository, with upkeep-oci on PATH, run:

```sh
upkeep-oci lint --json
```

This runs offline without a Docker daemon or external linter. Read JSON on
stdout and diagnostics on stderr. Use the [rule reference](../../docs/rules.md)
for the ten rule IDs, severities, examples and detection limits.

| Field | Interpretation |
| --- | --- |
| `schema_version` | Expect version 1; consult the [contract](../../docs/schema.md) for version changes. |
| `complete`, `unavailable` | False means files or findings could not be fully measured; name the gaps instead of calling the run clean. |
| `findings[].rule`, `findings[].severity`, `findings[].message` | Stable rule, severity and evidence for a proposed edit. |
| `findings[].file`, `findings[].line` | Real source location; show it with each finding before editing. |
| `summary.critical`, `summary.high`, `summary.moderate`, `summary.low`, `summary.info`, `summary.total` | Counts of reported, unsuppressed findings. |
| `summary.suppressed` | Findings removed by adjacent suppression comments. |
| `summary.skipped` | Unresolved references skipped by pinning checks; not verified pins. |

Exit 0 means the report ran, including empty scans and useful partial reports.
Findings alone do not fail it. Exit 1 means execution failed, no found file could
be parsed, or a gate rejected the result. Exit 2 means invalid arguments. Read
any report before interpreting a nonzero status.

`upkeep-oci lint --json --fail-on high` rejects high and critical findings.
Accepted thresholds are critical, high, moderate, low and info; each includes
more severe findings. Suppressed findings do not affect the gate. Additional
findings beyond the per-file limit still affect the gate even if not listed.
With a gate selected, an unavailable measurement other than finding_limit also
exits 1 because the gate could not be evaluated. Merely reaching the finding
listing limit does not cause that rejection, and skipped unresolved references
do not reject the gate. The full report is printed first.

Show the rule, message and location before making a justified edit. Check actual
build and runtime requirements before changing a base image, runtime user or
build stage. Suppression syntax is # upkeep-oci:ignore OCI005,OCI006 directly
above the instruction (or Compose image key), without an intervening blank line.
Explain existing suppressions and use new ones only for a documented, justified
exception; never suppress a finding or disable a check merely to get green.
Rerun lint and the project's build/tests after changes.

A clean report is not proof of safety or correctness. Checks do not model full
shell control flow, inspect inherited users, or resolve missing inputs; long RUN
instructions and unsupported shell syntax may receive no RUN findings. Report
these limits and any incomplete work.
