# upkeep-oci

A maintenance CLI for the container files in a repository: Dockerfiles and
Compose files. It is the container sibling of
[upkeep](https://github.com/llbbl/upkeep) (JS/TS) and
[upkeep-rs](https://github.com/llbbl/upkeep-rs) (Rust).

## Status

In development. `detect` inventories container files, image references and tools;
`deps` reports outdated image tags and digest drift.

Run `go run ./cmd/upkeep-oci detect [path] --json`; repeat `--file <name>` to scan
specific files. See [commands](./docs/commands.md) and the [JSON contract](./docs/schema.md).

Run `go run ./cmd/upkeep-oci deps [path] --json` to check freshness. Add
`--fail-on-outdated major` to fail on major updates; `minor` and `patch` include
smaller updates too.

Run `go run ./cmd/upkeep-oci lint [path] --json` for offline pinning and
Dockerfile checks; add `--fail-on high` to gate on high or critical findings.
See the [rule reference](./docs/rules.md) for examples and suppressions.

Run `go run ./cmd/upkeep-oci audit [path] --json` to scan referenced registry
images with Trivy; add `--fail-on high` to reject high and critical findings.

## Planned scope

- **Image freshness**: find image references whose tag has a newer release in
  the registry.
- **Pinning and lint**: flag `latest` and untagged images and a small set of
  Dockerfile problems.
- **Vulnerability audit**: normalize a scanner's findings into one JSON shape.

Written in Go.

## License

[MIT](./LICENSE)
