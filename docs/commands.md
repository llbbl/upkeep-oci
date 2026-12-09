# Commands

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
version.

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
