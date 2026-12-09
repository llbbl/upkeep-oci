# upkeep-oci

A maintenance CLI for the container files in a repository: Dockerfiles and
Compose files. It is the container sibling of
[upkeep](https://github.com/llbbl/upkeep) (JS/TS) and
[upkeep-rs](https://github.com/llbbl/upkeep-rs) (Rust).

## Status

In development. `detect` inventories container files, image references and tools.

Run `go run ./cmd/upkeep-oci detect [path] --json`; repeat `--file <name>` to scan
specific files. See [commands](./docs/commands.md) and the [JSON contract](./docs/schema.md).

## Planned scope

- **Image freshness**: find image references whose tag has a newer release in
  the registry.
- **Pinning and lint**: flag `latest` and untagged images and a small set of
  Dockerfile problems.
- **Vulnerability audit**: normalize a scanner's findings into one JSON shape.

Written in Go.

## License

[MIT](./LICENSE)
