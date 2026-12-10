# JSON output contract

With `--json`, a report is exactly one JSON object on stdout, followed by a
newline. Logs, warnings and diagnostics go to stderr. Consumers should accept
additional fields and check `schema_version` before interpreting a report.

## Shared report fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Contract version, currently `1`. |
| `complete` | boolean | Every measurement required by this command was completed. Always present, including when false. |
| `unavailable` | array of objects | Measurements that could not be made. Empty is `[]`, never `null`. |

Each unavailable entry has three required string fields: `what` identifies the
measurement or image, `reason` is a machine-readable reason code, and `detail`
explains the gap for a person. Command implementations define their reason codes;
the examples below illustrate `registry_failed` and `scanner_missing`.
Unavailable measurements must not be represented as successful empty results.
A partial run sets `complete: false` and explains each gap in `unavailable`;
a complete run has an empty list. A missing optional tool is only a gap when the
command needs it for a measurement, not simply because it is absent from PATH.

In Go, embed `output.ReportHeader` by value and construct it with
`output.NewReportHeader(complete, unavailable...)`. The `UnavailableList` field
encodes even a nil slice as `[]`; the header deliberately has no JSON marshaler,
so embedding it preserves command-specific fields. `Output.WriteReport` requires
JSON mode and an object with the required version-1 header fields under their exact lower-case names. Missing,
null, repeated or incorrectly typed header fields, and unavailable entries with a repeated key or without a non-empty `what`, `reason` and `detail`, are rejected before writing. Commands provide their own human
output and return any write error through the existing error/exit handling.

The version increases when a field is removed or renamed, a field's type changes,
or a condition changes its exit code. Adding a field does not increase the
version. Changes to exit behavior without a report still require a version bump
and release documentation, even though no version can be emitted on that path.

## Locations and severity

A location has `file` (string) and `line` (integer). Paths are relative to the
working directory and use forward slashes; lines start at 1. Commands may embed
these fields in a finding or put location objects in a `locations` array when an
image is referenced more than once. Producers must supply real source locations.

Lint and audit share this severity order, from most to least severe:
`critical`, `high`, `moderate`, `low`, `info`. Values are lower-case strings;
`medium` and unknown values are rejected. In Go, `ParseSeverity` validates a
string, and `Severity.Rank()` assigns 5 to critical through 1 to info (0 for an
invalid value). JSON encoding and decoding reject invalid severities too.

A severity `summary` always includes integer counts `critical`, `high`,
`moderate`, `low`, `info`, and `total`, including zero counts. `total` equals the
sum of those severity counts and the number of reported findings. A vulnerability
affecting two packages is two findings. Commands may add other summary fields,
such as the number of suppressed lint findings. The deps summary instead counts
update classifications; it is not a severity summary.

## Exit status and errors

| Status | Meaning |
| --- | --- |
| `0` | The command ran and produced its report. Findings alone do not fail it. |
| `1` | The run failed, measured nothing it can stand behind, or an opt-in gate rejected the result. |
| `2` | Arguments were rejected. |

Outdated images, lint findings and vulnerabilities exit 0 by default. A partial
report with useful measurements can exit 0. When nothing could be measured, such
as an audit without a scanner or deps with every registry check failing, exit 1.
A successful discovery that finds no container files exits 0 with empty lists.

Whenever a report exists, write it in full to stdout before a nonzero exit and
send the reason to stderr. A failure before a report exists leaves stdout empty.
Under `--json`, the error diagnostic is an object with exactly two string fields,
`code` and `message`, for example `{"code":"command_failed","message":"could not write report"}`.
It is separate from the report and carries no `schema_version`. Codes currently
in use are:

| Code | Meaning |
| --- | --- |
| `command_failed` | An execution or output failure without a more specific code. |
| `invalid_arguments` | Rejected arguments; `message` includes usage. |

Help and version output are also not reports and carry no `schema_version`.
Their existing JSON shapes are `{"help":"..."}` and `{"version":"dev"}`;
version may also carry `commit` and `date`.

The commands provide these opt-in gates:

| Gate | Commands | Rejects with exit 1 when |
| --- | --- | --- |
| `--fail-on <severity>` | audit | A finding has the named severity or a more severe one, or the report is incomplete. |
| `--fail-on <severity>` | lint | A finding has the named severity or a more severe one, or an unavailable entry has a reason other than `finding_limit`. Skipped unresolved references do not reject the gate. |
| `--fail-on-outdated <major\|minor\|patch>` | deps | An outdated tag meets the selected classification threshold (major; major or minor; any of the three, respectively). |

Gates do not change report contents. Each command applies its gate after writing
the full report. Invalid gate arguments exit 2.

## Worked examples

These four examples illustrate the shared shapes, rather than freezing the
command-specific fields. Each command's implementation owns and documents those
fields when it is added.

### detect

```json
{
  "schema_version": 1,
  "complete": true,
  "unavailable": [],
  "files": [{"path": "Dockerfile", "kind": "dockerfile"}],
  "images": [
    {"image": "node:22-alpine", "raw": "node:22-alpine", "resolved": true, "unresolved_variables": [], "locations": [{"file": "Dockerfile", "line": 1}]}
  ],
  "tools": {"docker": {"present": false, "version": ""}, "trivy": {"present": false, "version": ""}, "grype": {"present": false, "version": ""}}
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `files` | array of objects | Sorted by `path`, relative to the scan root with forward slashes; `kind` is `dockerfile` or `compose`. Empty is `[]`. Includes unavailable container files. |
| `images` | array of objects | Sorted references, grouped by image and resolution metadata. Empty is `[]`. |
| `images[].image` | string | Resolved image value, or the parser's partially resolved value when variables are missing. |
| `images[].raw` | string | Original reference before interpolation. |
| `images[].resolved` | boolean | Whether the reference resolved completely. |
| `images[].unresolved_variables` | array of strings | Missing variable names, sorted and unique. Empty is `[]`. |
| `images[].locations` | array of locations | Real source locations relative to the working directory, sorted by file and line; duplicate locations appear once. |
| `tools` | object | One entry each for `docker`, `trivy` and `grype`. |
| `tools.*.present` | boolean | Whether the executable was found on PATH, even if its version probe failed. |
| `tools.*.version` | string | Trimmed version output, or `""` when absent or unknown. |

For `detect`, missing optional tools do not create unavailable entries. File
and source gaps use the reason codes documented in [commands](./commands.md).

### deps

```json
{
  "schema_version": 1,
  "complete": false,
  "unavailable": [
    {"what": "registry.example/app:1.0.0", "reason": "registry_timeout", "detail": "list tags: registry request timed out"}
  ],
  "images": [
    {"image": "node", "current": "22.1.0-alpine", "latest": "22.2.0-alpine", "update_type": "minor", "locations": [{"file": "Dockerfile", "line": 1}]}
  ],
  "digest_drift": [],
  "unversioned": [],
  "unresolved": [],
  "summary": {"total": 2, "checked": 1, "outdated": 1, "major": 0, "minor": 1, "patch": 0, "variant": 0}
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `images` | array of objects | Successful tag checks, in canonical reference order. Empty is `[]`. The same repository may occur with different current tags or pinned digests. |
| `images[].image` | string | Repository in familiar form, without tag or digest; custom registry hosts are retained. |
| `images[].current` | string | Current tag. |
| `images[].latest` | string | Best comparable tag, or the current tag when no newer candidate exists. |
| `images[].update_type` | string | `major`, `minor`, `patch`, `variant`, or `""` when up to date. |
| `images[].variant_version_change` | object, optional | `from` and `to` strings when the variant version changes, including alongside a main-version update. |
| `images[].note` | string, optional | Release-note and backup reminder for major updates of a listed stateful service. |
| `images[].locations` | array of locations | All source locations, sorted by file and line, without duplicates. |
| `digest_drift` | array of objects | Changed digests only. Empty is `[]`. Each entry has `image` (full familiar pinned reference), `current` (pinned digest), `latest` (tag's present digest), and `locations`. |
| `unversioned` | array of objects | Skipped unversioned or absent tags. Each has `image`, a human-readable `reason`, and `locations`. Empty is `[]`. |
| `unresolved` | array of objects | Skipped unresolved references. Each has the parser's `image` (or its raw expression for an empty expansion), a human-readable `reason` naming missing variables or explaining the empty expansion, and `locations`. Empty is `[]`. |
| `summary.total` | integer | Distinct references across successful, skipped and unavailable results. Resolved aliases share one count. |
| `summary.checked` | integer | Images with at least one successful tag or digest check. |
| `summary.outdated` | integer | Sum of the four update-classification counts; excludes digest drift. |
| `summary.major`, `summary.minor`, `summary.patch`, `summary.variant` | integers | Counts of outdated tags by classification, including zero counts. |

### lint

```json
{
  "schema_version": 1,
  "complete": true,
  "unavailable": [],
  "findings": [
    {"rule": "OCI001", "severity": "high", "message": "Image has no tag or uses latest: alpine", "file": "Dockerfile", "line": 1},
    {"rule": "OCI003", "severity": "moderate", "message": "Final stage has no USER instruction", "file": "Dockerfile", "line": 1}
  ],
  "summary": {"critical": 0, "high": 1, "moderate": 1, "low": 0, "info": 0, "total": 2, "suppressed": 0, "skipped": 0}
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `findings` | array of objects | Sorted by file, line, rule ID and message. Empty is `[]`. |
| `findings[].rule` | string | Stable rule ID from [rules](./rules.md). |
| `findings[].severity` | string | Default severity of the rule. |
| `findings[].message` | string | Fixed rule text with optional source values of at most 200 bytes each. |
| `findings[].file`, `findings[].line` | string, integer | Original source location, relative to the working directory. |
| `summary` | object | All five severity counts and their `total`, excluding suppressed findings. |
| `summary.suppressed` | integer | Findings removed by an adjacent rule suppression comment. |
| `summary.skipped` | integer | Unresolved image references skipped by pinning checks, counted once per source location and image. |

### audit

```json
{
  "schema_version": 1,
  "complete": false,
  "unavailable": [
    {"what": "vulnerability_scan", "reason": "scanner_missing", "detail": "Trivy is not installed"}
  ],
  "scanner": {"name": "trivy", "version": "", "probed": true, "available": false, "argument_separator": false},
  "images": [{"image": "docker.io/library/alpine:3.21", "scanned": false, "locations": [{"file": "Dockerfile", "line": 1}]}],
  "skipped": [],
  "findings": [],
  "summary": {"critical": 0, "high": 0, "moderate": 0, "low": 0, "info": 0, "total": 0}
}
```

This audit example exits 1: its zero counts describe the findings it could report,
while `complete` and `unavailable` make clear that no scan established safety.

| Field | Type | Meaning |
| --- | --- | --- |
| `scanner` | object | Scanner name, version (empty when unknown), `probed`, availability of the required scan, and `argument_separator` indicating whether the capability probe accepted `--`. |
| `scanner.probed` | boolean | Whether scanner discovery and capability inspection were attempted. When false, `available` and `argument_separator` carry no measurement; the human summary says not probed. |
| `images` | array of objects | Distinct canonical resolved images, sorted by image, including those that could not be scanned. Empty is `[]`. |
| `images[].image` | string | Image re-rendered from its parsed registry, repository, tag and digest. |
| `images[].scanned` | boolean | A valid scanner report was obtained for this image. A successful scan with no findings is still true. |
| `images[].locations` | array of locations | Every source location for this image, sorted by file and line, without duplicates. |
| `skipped` | array of objects | Unresolved references, with `image`, explanatory `reason` and `locations`. Also recorded in `unavailable`. Empty is `[]`. |
| `findings` | array of objects | One vulnerability per advisory, package and image, ordered by image then descending severity, advisory ID and package. Empty is `[]`. |
| `findings[].advisory_id` | string | Advisory identifier, such as a CVE ID. |
| `findings[].image` | string | Canonical image, matching an entry in `images`. |
| `findings[].package` | string | Affected package name. |
| `findings[].installed_version` | string | Reported installed version, empty when unknown. |
| `findings[].fixed_version` | string | Scanner's fixed version or versions, empty when no fix is reported. |
| `findings[].fix_available` | boolean | The scanner supplied a nonblank fixed version. |
| `findings[].severity` | severity | One of the five shared severities; Trivy `MEDIUM` becomes `moderate` and `UNKNOWN` becomes `info`. |
| `findings[].title` | string | Scanner's advisory title, empty when absent. |
| `summary` | severity summary | Counts of deduplicated findings, including all five severity counts and `total`. |

## Golden output tests

Command tests can call `golden.Compare(t, "testdata/report.golden", got)` to
compare exact bytes. A mismatch reports the first differing line with `-want`
and `+got` text, quoted to expose whitespace and missing trailing newlines.
Files are only rewritten with the test binary's `-update` flag or
`UPDATE_GOLDEN=1`. Run `go test ./internal/<command-package> -update` for a package
that imports the helper, or `UPDATE_GOLDEN=1 go test -count=1 ./...` across packages.
Create the `testdata` directory first, review generated changes, and keep update
mode off in CI. Missing files fail outside update mode.

Documented command output uses an HTML comment of the form
`<!-- command-output: INVOCATION -->` on its own line. The marker contains the
exact invocation, without a path, such as `upkeep-oci detect --json`. Above it
are a `sh` or `bash` fenced block holding only that invocation and one empty
line; below it are a `json` or `text` fenced block holding the output and one
empty line or the end of the file. Every line of this layout ends with a
newline, a closing line at the end of the file included. The output block closes with a line that
is exactly three backticks; no other line in it contains three backticks, and
it has no empty line.
A marker laid out any other way is an error. Tests run the invocation from a
temporary copy of the CLI repository fixture (the deps fixture for `deps`),
with the fake registry and scanner; it must exit 0 and print nothing on
stderr. Output bytes, including their trailing newline, are compared exactly.
A document with an error is reported and never rewritten, even in update mode.
Illustrative schema objects and Dockerfile snippets without a marker are not
captured command output.

`go test ./internal/cli -run TestDocumentation` regenerates the marked output in
README.md and every `.md` file under `docs/` and `skills/`, and compares it
exactly. `UPDATE_GOLDEN=1 go test ./internal/cli -run TestDocumentationExamples -count=1`
rewrites it: everything between the output block's opening line and its
closing line is replaced, so review the diff before accepting it. The
invocation in a marker starts with its command and is plain: no flag before
the command, and no quotes, pipes or placeholders. Nothing else in a document
is checked against the CLI yet.
