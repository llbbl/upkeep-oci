---
name: upkeep-oci-audit
description: Audit referenced container images with Trivy through upkeep-oci and prioritize remediation without hiding coverage gaps.
---

Use when asked to check known vulnerabilities in Dockerfile or Compose image
references. Install Trivy separately: brew install trivy on macOS, or use the
[Trivy installation guide](https://trivy.dev/docs/latest/getting-started/installation/)
linked in [commands](../../docs/commands.md#audit). From the target repository,
with upkeep-oci on PATH, run:

```sh
upkeep-oci audit --json
```

Read stdout as one JSON document and stderr as diagnostics. Trivy needs network
access to registries and advisory databases, but no Docker daemon.

| Field | Interpretation |
| --- | --- |
| `schema_version` | Expect version 1; consult the [contract](../../docs/schema.md) for other versions. |
| `complete`, `unavailable[].what`, `unavailable[].reason`, `unavailable[].detail` | Check first. False is incomplete, never a clean result, even with zero findings; report each missing measurement and why. |
| `scanner.name`, `scanner.version`, `scanner.probed`, `scanner.available`, `scanner.argument_separator` | Scanner capability, not just installation. When not probed, availability and separator support are unmeasured. |
| `images[].image`, `images[].scanned`, `images[].locations[].file`, `images[].locations[].line` | Every resolved image and its sources; only scanned images have a valid scan report. |
| `skipped[].image`, `skipped[].reason`, `skipped[].locations` | Unresolved references, also unavailable; do not guess their values. |
| `findings[].advisory_id`, `findings[].image`, `findings[].package`, `findings[].installed_version` | Advisory, affected image, package and installed version. |
| `findings[].fixed_version`, `findings[].fix_available`, `findings[].severity`, `findings[].title` | Reported fix, whether one was supplied, severity and title. An absent fix is not a safety claim. |
| `summary.critical`, `summary.high`, `summary.moderate`, `summary.low`, `summary.info`, `summary.total` | Counts deduplicated by advisory, package and image. Trivy MEDIUM maps to moderate and UNKNOWN to info. |

Exit 0 means a report ran, including useful partial scans or an empty repository.
Findings alone do not fail it. Exit 1 means failure, no referenced image could
be scanned, or a gate rejected the result; read any report still on stdout.
Exit 2 means invalid arguments. `upkeep-oci audit --json --fail-on high` rejects
high and critical findings after printing the report. Other accepted thresholds
are critical, moderate, low and info; each includes more severe findings.
With a gate selected, an incomplete report also exits 1 because the gate could
not be evaluated. The full report is printed first.

Show each advisory, package, image, fix information and source locations before
editing any reference. Prioritize by severity and application exposure, check
upstream advisories and image releases, then propose a compatible image update.
A package fix version is not necessarily an image tag. For stateful services,
check release notes and take a data backup before a major image upgrade. Verify
application behavior and rerun audit after the requested changes. If no fix is
reported, explain the risk and practical mitigations; never hide findings with
filters or disable a check to make a run green.

Limits: only referenced registry images are scanned, including bases in build
Dockerfiles; the application's built image is not built or scanned. Advisory
coverage is limited by Trivy's data. Runs scan at most 100 distinct images,
sequentially, with a ten-minute deadline and 64 MiB combined output per process.
Findings are bounded to 16 MiB per image and per run; images exceeding a finding
limit have none of their findings listed and are unavailable. Repository Trivy
configuration/ignores and TRIVY_ environment overrides are disabled; a scanner
inside the scan root is rejected. See [isolation and limits](../../docs/commands.md#scanner-isolation-and-limits).
