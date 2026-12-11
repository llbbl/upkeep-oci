# upkeep-oci

A maintenance CLI for the container files in a repository: Dockerfiles and
Compose files. It is the container sibling of
[upkeep](https://github.com/llbbl/upkeep) (JS/TS) and
[upkeep-rs](https://github.com/llbbl/upkeep-rs) (Rust).

Inventory image references, check freshness, lint pinning and Dockerfile mistakes,
and audit known vulnerabilities with Trivy. Commands report findings without
rewriting files or building images.

## Install

With Homebrew, on macOS or Linux:

```sh
brew install llbbl/tap/upkeep-oci
```

Or use the install script, which puts the latest release for macOS or Linux
(amd64 or arm64) in `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/llbbl/upkeep-oci/main/scripts/install.sh | sh
```

To pin a version and choose a directory, download the script and set its environment:

```sh
UPKEEP_OCI_VERSION=v0.1.0 UPKEEP_OCI_INSTALL_DIR="$HOME/bin" sh install.sh
```

The installer verifies SHA-256 before replacing the binary. Add the install
directory to PATH.

Or build with the Go version in `mise.toml`:

```sh
go build -o ./bin/upkeep-oci ./cmd/upkeep-oci
```

Run `./bin/upkeep-oci` from the target repository, or add its directory to PATH
to use the examples below. Install Trivy separately for audit; see
[setup](./docs/commands.md#audit).

## Examples

Actual outputs from the test fixtures with a fake registry and scanner follow.
These illustrate the report, not current registry or vulnerability data.

```sh
upkeep-oci detect --file app/release.recipe
```

<!-- command-output: upkeep-oci detect --file app/release.recipe -->
```text
1 container files, 1 image references
  app/release.recipe (dockerfile)
Images:
  alpine:3.21
    app/release.recipe:1
Tools:
  docker: Docker version 29.0.0
  trivy: present (version unknown)
  grype: missing
```

```sh
upkeep-oci deps --file compose.yaml
```

<!-- command-output: upkeep-oci deps --file compose.yaml -->
```text
1 images, 1 checked, 1 outdated (major: 1, minor: 0, patch: 0, variant: 0)
major updates:
  registry.test/postgres: 1.0 -> 2.0
    Read the release notes and take a backup before upgrading.
Digest drift:
  registry.test/postgres:1.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa -> sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

```sh
upkeep-oci lint --file app/release.recipe
```

<!-- command-output: upkeep-oci lint --file app/release.recipe -->
```text
2 findings: 0 critical, 0 high, 1 moderate, 0 low, 1 info
app/release.recipe:
  1: OCI002 [info] Image uses a mutable tag without a digest: alpine:3.21
  1: OCI003 [moderate] Final stage has no USER instruction
Suppressed: 0; skipped unresolved references: 0
```

```sh
upkeep-oci audit --file app/release.recipe
```

<!-- command-output: upkeep-oci audit --file app/release.recipe -->
```text
5 vulnerabilities: 1 critical, 1 high, 1 moderate, 1 low, 1 info
Scanner: trivy Version: 0.77.0 (available: true, argument separator: true)
Image: docker.io/library/alpine:3.21 (scanned: true)
  app/release.recipe:1
  critical CVE-CRITICAL openssl 1.0 -> 1.1 (fix available: true): Critical issue
  high CVE-HIGH busybox 1.0 ->  (fix available: false): High issue
  moderate CVE-MEDIUM libc 1.0 -> 1.1 (fix available: true): Medium issue
  low CVE-LOW zlib 1.0 -> 1.1 (fix available: true): Low issue
  info CVE-UNKNOWN odd\u001b[2J 1.0 ->  (fix available: false): Title\u001b[31m unsafe
```

Use `--json` for machine-readable stdout; diagnostics go to stderr. Findings
exit 0 by default. Check completeness even when the exit status is 0.

Read the [commands](./docs/commands.md), [JSON contract](./docs/schema.md),
[lint rules and suppressions](./docs/rules.md), and [tag comparison rules](./docs/tags.md).
Companion skills: [deps](./skills/upkeep-oci-deps/SKILL.md),
[audit](./skills/upkeep-oci-audit/SKILL.md), [lint](./skills/upkeep-oci-lint/SKILL.md).

## License

[MIT](./LICENSE)
