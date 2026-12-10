# Commands

## deps

```sh
upkeep-oci deps [path] [--file <name> ...] [--fail-on-outdated <major|minor|patch>] [--json]
```

Checks image tags against their registries and reports the newest comparable
version using the [tag rules](./tags.md). It uses the same file discovery,
interpolation, source locations and path rules as `detect` below, including its
protections for untrusted repositories. It never rewrites container files.

Each distinct resolved reference is checked once with all its source locations;
equivalent short and fully qualified image names share one entry. Versioned tags
are compared within their precision, prefix and variant family. Up-to-date images
keep their current tag as `latest` and an empty `update_type`. A pinned reference
with a versioned tag also checks whether that tag now points at a different
digest. Digest drift is reported separately and does not count as an outdated tag.
Tag and digest checks retain any successful measurements if the other fails.
Digests using different algorithms cannot establish drift; that comparison is
unavailable with reason `digest_algorithm_mismatch`.

Unversioned tags, references without a tag (including digest-only references),
and unresolved variables are listed separately with a reason and are never
queried. They do not make the report incomplete. Malformed resolved references
are unavailable with reason `invalid_reference`.
An image expression that expands to an empty name retains its original expression
in the unresolved section with an explanation of the empty expansion.

Major updates of these repositories carry a reminder to read the release notes
and take a backup: `postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `valkey`,
`rabbitmq`, `kafka`, `elasticsearch`, `opensearch`, `clickhouse`, `cassandra`,
`qdrant`, `weaviate`, `milvus`, `etcd`, `minio`. Matching uses the last repository
component, regardless of registry or namespace.

The registry client uses Docker credentials and its own concurrency and request
limits. The command does not enable insecure registry access, and compares at
most eight images at a time. At most 500
distinct versioned references are queried, in sorted canonical name order;
remaining references are unavailable with reason `image_limit`. Invalid tags
returned by registries are ignored. Human output escapes control characters
throughout, including in image names, tags and failure messages.
Credential helper failures appear as `registry_credential_helper` in the image's
unavailable entry, naming the helper and including a control-escaped tail of its
stderr (at most 2 KiB before escaping).

Without `--json`, output shows counts, updates grouped by classification, digest
drift, skipped images and unavailable measurements. With `--json`, stdout contains
exactly one [report](./schema.md#deps) followed by a newline. Registry failures
set `complete: false` and use `registry_not_found`, `registry_unauthorized`,
`registry_rate_limited`, `registry_timeout`, `registry_network`, `registry_invalid`,
`registry_page_limit` or `registry_canceled`; an unclassified failure uses
`registry_failed`. File gaps use the same reasons as `detect`.

Outdated images exit 0 by default. A partial run with at least one image measured
also exits 0; if every measurement fails, the full report is printed before exit
1. Empty scans and scans containing only skipped references exit 0. The optional
gate rejects major updates with `major`, major or minor updates with `minor`,
and major, minor or patch updates with `patch`. Variant-only changes and digest
drift do not trigger these gates. The gate considers only measured results;
JSON reports expose completeness in `complete`. Rejection prints the unchanged
report before exit 1 and a diagnostic on stderr. Invalid arguments, including any other gate
value, exit 2 with no report.

## detect

```sh
upkeep-oci detect [path] [--file <name> ...] [--json]
```

Lists container files, their image references and the optional tools `docker`,
`trivy` and `grype`. It runs offline and needs no Docker daemon or scanner.
The default path is the working directory. A path may name a directory or one
container file. Paths are used literally, without glob or shell expansion by
the command.

Repeat `--file` to replace the directory walk with named files. Relative names
are relative to the directory path, or to the working directory when no path is
given. Absolute names must stay inside that directory. Explicit files bypass
ignore rules; an unusual explicit filename is treated as a Dockerfile.
An absent root or explicitly named file, an empty `--file`, an explicit file
outside the root, or multiple positional paths is rejected with exit 2.

Discovery recognizes `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`,
`Containerfile`, `Containerfile.*`, `compose.yaml`, `compose.yml`,
`docker-compose.yaml`, `docker-compose.yml`, and the `compose.*.yaml|yml` and
`docker-compose.*.yaml|yml` variants. It skips `.git`, `node_modules`, `vendor`,
`target` and `dist` directories, and applies root and nested `.gitignore` rules,
including negation. Git is never executed. A Compose `build:` source also adds
its Dockerfile, including unusual names. Remote build contexts and build
sources outside the root are reported as unavailable.

Image interpolation uses Dockerfile `ARG` defaults and Compose defaults.
Process environment variables and `.env` files are not interpolation inputs.
The report preserves raw references, resolution status, missing variables and
real source locations. Stage aliases and `scratch` are excluded. Equal
references with equal resolution metadata share a list of source locations.

Without `--json`, output contains counts followed by the files, images, tools
and any unavailable measurements. With `--json`, stdout contains exactly one
[report](./schema.md#detect) and a newline. Diagnostics go to stderr.
Missing optional tools do not make the report incomplete. A tool found on PATH
that fails, times out or prints no version remains present with an unknown
version. Otherwise, the version is the trimmed first line of the tool's output.

An empty scan and a partial report exit 0. Parse failures and unreadable
container files set `complete: false` and name each gap in `unavailable`, while
other files are still reported. A traversal failure, such as an unreadable
directory or ignore file, prevents a report and exits 1. Rejected arguments
exit 2. Findings do not change the exit status.

### Untrusted repositories

- Container sources, including Compose includes and extends targets, are
  limited to 4 MiB each. Larger sources are not parsed and appear as
  `file_too_large`. Ignore files have the same read limit; an unreadable or
  oversized ignore file stops discovery.
- Discovery does not descend into symlinked directories. A symlink is followed
  only when it stays inside the scan root; a source reached through a symlink
  that leads outside it is reported as `outside_root`. A symlink whose target
  is an absolute path is treated as leaving the root, wherever it points.
  Special files are rejected as `unsupported_file`; they cannot block a read.
- Discovery stops with exit 1 after 100,000 directory entries, including
  non-container and skipped entries. Directories are read in bounded batches.
- The explicit scan root establishes the boundary. All discovered and
  referenced sources must stay inside it; `..` and absolute build, include or
  extends paths cannot escape it. The root itself may be reached through a
  symlink. It is opened once and stays open throughout the scan, so replacing
  its pathname cannot redirect later reads. Literal path components must exist
  before `..` is applied; `missing/../Dockerfile` is rejected.
- The path and each `--file` value are resolved the way the operating system
  resolves them: `..` after a symlinked directory is the parent of the link's
  target. Files are listed by where their directory really is, so a file
  named through a symlinked directory appears once, under its real path. A
  `--file` whose directory resolves outside the scan root is rejected.
- Reported locations are relative to the real working directory, with
  symlinks resolved, so each one opens the reported file from the shell that
  ran the command even when that shell reached its directory through a
  symlink.
- A `.gitignore` that is a symlink to a missing file counts as no ignore file.
- The summary writes control and invisible formatting characters from file
  names, image references and messages as escapes such as `\u001b`, so a
  repository cannot send terminal control sequences. JSON output is unchanged.
- Tool probes use fixed arguments: `docker --version`, `trivy --version` and
  `grype version`. Each process has a one-second timeout, with at most one
  additional second to drain inherited output pipes. Version output is limited
  to 4 KiB. Repository data is never passed as tool arguments.

Other unavailable reasons are `file_missing`, `file_unreadable`, `outside_root`,
`parse_failed`, `remote_build` and `compose_warning`. Missing or remote Compose
includes create gaps; informational compatibility warnings do not make a
measured report incomplete.

## lint

```sh
upkeep-oci lint [path] [--file <name> ...] [--fail-on <severity>] [--json]
```

Checks image pinning and common Dockerfile problems using the ten
[lint rules](./rules.md). It uses the same file discovery, explicit path rules,
bounded source reader and offline interpolation as `detect`. It makes no
network requests and starts no tools or other processes.

Without `--json`, the command prints severity counts, then findings grouped by
file in line order, followed by suppressed and skipped counts and unavailable
measurements. Repository text is escaped for safe terminal output. With
`--json`, it writes one [lint report](./schema.md#lint).

Findings exit 0 by default. `--fail-on critical|high|moderate|low|info` exits 1
if a finding meets or exceeds that severity, after writing the full
report. It also rejects a report with any unavailable measurement other than
`finding_limit`; findings at the threshold take precedence in the diagnostic.
The listing limit does not fail the gate by itself because evaluation continues
past that limit. Skipped unresolved references do not fail the gate, and a
suppressed finding does not meet it. Unknown severity values,
including `medium` and an empty value, are rejected with exit 2.

A parse or read failure sets `complete: false` and creates an unavailable
entry; other files are still checked. When files were found but none could be
parsed, the command writes its report and exits 1. An empty scan exits 0.
Unresolved image references count as `summary.skipped`, without a pinning
finding. A file contributes at most 1,000 reported findings. Additional
findings create one `finding_limit` unavailable entry for that source file
and make the report incomplete. Evaluation continues for the severity gate
and suppression count; severity totals count only the listed findings.
Values quoted in finding messages are limited
to 200 bytes, including an ellipsis when shortened.

## audit

```sh
upkeep-oci audit [path] [--file <name> ...] [--fail-on <severity>] [--json]
```

Audits the registry images referenced by Dockerfiles and Compose files through
Trivy. It uses the same path, `--file`, discovery, interpolation and location
rules as `detect`. It scans each resolved image once, including references in
build Dockerfiles, without building or using locally cached Docker images.
Equivalent Docker Hub names share a scan and combine their source locations.
Unresolved references are skipped with their locations and missing variables;
they make the report incomplete.

Install Trivy separately on macOS with `brew install trivy`, or follow the
[Trivy installation guide](https://trivy.dev/docs/latest/getting-started/installation/)
for your platform. Trivy needs network access to the registry and its advisory
databases. No Docker daemon is needed. An executable's version alone is not
enough: audit inspects `trivy image --help` for the required flags and JSON,
vulnerability and remote-image support, then probes the exact flags with help.
The report records whether detection was attempted, the trimmed first line of
the version output, availability and whether the argument separator
`--` was accepted; scans use that separator when supported.
No valid resolved images means the scanner is not probed; `scanner.probed` is
false, so its availability and argument-separator fields are unmeasured.

JSON stdout is one [audit report](./schema.md#audit), even when no image could
be scanned. It includes normalized findings, all image locations, scan status,
skipped references, unavailable measurements and severity counts. Trivy `MEDIUM`
maps to `moderate`, and `UNKNOWN` maps to `info`. The same advisory and package
in the same image is counted once. Without `--json`, counts precede image groups,
whose findings are ordered by severity, then skipped and unavailable entries.
All untrusted strings are escaped for safe terminal display.

Findings exit 0 by default. `--fail-on critical|high|moderate|low|info` rejects
findings at the selected severity or above with exit 1, after the full report
is printed. It also rejects any incomplete report, including skipped unresolved
references; findings at the threshold take precedence in the diagnostic.
Invalid or empty gate values exit 2. Without the gate, a partial scan with at least
one measured image exits 0; if no image could be measured it exits 1. An empty
repository needs no scanner and exits 0 with an empty, complete report.

### Scanner isolation and limits

Scans are sequential and limited to 100 distinct valid images per invocation.
Each process has a ten-minute timeout, and its entire process group is killed
on timeout or interruption. Each process's combined stdout and stderr is limited
to 64 MiB; exceeding it fails that image. The findings kept for one image, and
for one run, are limited to 16 MiB as written in the report, about 40,000
typical findings; an image that would pass the limit is
reported as `finding_limit` and none of its findings are listed. Capability
probes use a one-second
timeout and smaller output bounds. Image references are validated and rendered
from parsed components before any scan, and passed as a single argument.
The configured deadline is also passed through Trivy's `--timeout` flag.
Trivy is found on PATH as a shell finds it. If that executable, or the file it
links to, is inside the scan root, it is not run and every image is reported
as `scanner_unavailable`; audit does not look further along PATH for another.
A relative or empty PATH entry is never used.

Trivy runs in an empty temporary directory outside the repository, removed
afterwards. Configuration and ignore files are explicitly disabled with
`/dev/null`, so nothing in the repository can alter its flags or filtering.
It inherits your environment, including proxy settings, Docker credentials
and its database cache in your home directory, except variables whose names
start with `TRIVY_`: a filter exported in a shell cannot hide findings from
a report that says it is complete.

A failed image does not stop the others. A report explicitly identifying a
non-image artifact is rejected. Unavailable reasons include
`scanner_missing`, `scanner_unsupported`, `scanner_unavailable`, `scanner_failed`,
`scanner_timeout`, `scanner_interrupted`, `scanner_invalid_json`,
`output_too_large`, `finding_limit`, `invalid_reference`, `unresolved_reference`
and `image_limit`,
alongside discovery's file gaps. Successful scanner stderr is discarded. A failed
scan includes at most the last 2 KiB of its stderr in its unavailable detail,
including when a successful process printed malformed JSON. URL userinfo,
authorization values and named secret parameters are replaced by `[redacted]`
before control characters are escaped. When stderr is cut, its first partial line
is also replaced by `[redacted]`, unless it starts with a line break.
A parameter is a name ending in `token`,
`password`, `passwd`, `secret`, `api_key` or `apikey`, followed by `:` or `=` and
a value; the value runs to the next space or control character, or to the closing quote when it
is quoted. It is replaced even where it is part of an image name, because the
entry already names the image. The rest of the scanner's message is
shown as written.
