---
name: upkeep-oci-deps
description: Check Dockerfile and Compose image freshness and guide reviewable image upgrades with upkeep-oci.
---

Use when asked to check outdated container images or plan image upgrades. From
the target repository, with upkeep-oci on PATH, run:

```sh
upkeep-oci deps --json
```

Read stdout as one JSON document; diagnostics are on stderr. Credentials come
from the user's Docker configuration, including credential helpers. A value in
DOCKER_AUTH_CONFIG is used as Docker itself uses it; do not invent another
credential mechanism or print secrets.

| Field | Interpretation |
| --- | --- |
| `schema_version` | Expect version 1; check the [contract](../../docs/schema.md) before interpreting another version. |
| `complete`, `unavailable` | False means measurements are missing; list each gap and its explanation. A partial result is not a full freshness check. |
| `summary.total`, `summary.checked`, `summary.outdated` | Distinct references, references with a successful measurement, and outdated tags. |
| `summary.major`, `summary.minor`, `summary.patch`, `summary.variant` | Counts by update classification; digest drift is separate. |
| `images[].image`, `images[].current`, `images[].latest`, `images[].update_type` | Repository, current tag, best comparable tag and classification. An empty classification means up to date. |
| `images[].variant_version_change.from`, `images[].variant_version_change.to`, `images[].note` | Optional variant change and stateful-service reminder. |
| `images[].locations[].file`, `images[].locations[].line` | Sources to show alongside the proposed update. |
| `digest_drift[].image`, `digest_drift[].current`, `digest_drift[].latest`, `digest_drift[].locations` | A pinned tag now has different content; inspect the rebuild before changing its digest. |
| `unversioned[].image`, `unversioned[].reason`, `unversioned[].locations` | No comparable version; skipped rather than proven current. |
| `unresolved[].image`, `unresolved[].reason`, `unresolved[].locations` | Missing defaults or empty expansion; report the missing input rather than guessing. |

Exit 0 means a report was produced, including useful partial runs, empty scans
and scans containing only skipped references. Exit 1 means execution failed, no
measurement succeeded when there were unavailable checks, or an opt-in gate
rejected the report. Exit 2 means invalid arguments. Read any report on stdout
before interpreting a nonzero exit.

For CI, `upkeep-oci deps --json --fail-on-outdated major` rejects major updates;
minor rejects major and minor; patch rejects all three. Variant-only changes
and digest drift never trigger this gate. The report is unchanged by the gate.
The gate considers only measured updates; always inspect `complete` and
`unavailable` even when it passes.

Show the finding, current and target values, classification and source locations
before editing a reference. Follow the [tag rules](../../docs/tags.md): suggestions
preserve precision, prefix and variant family, not application compatibility.
Before a major update of a database, queue or search store, read upstream release
notes and take a backup of its data; built-in reminders are not an exhaustive
inventory of stateful services. Plan migrations and rollback before applying it.
Make only requested changes, verify application behavior, and rerun the check.
Report unresolved and unavailable work; never disable a check to get green.
