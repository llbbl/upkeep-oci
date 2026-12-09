# upkeep-oci

A maintenance CLI for the container files in a repository: Dockerfiles and
Compose files. It is the container sibling of
[upkeep](https://github.com/llbbl/upkeep) (JS/TS) and
[upkeep-rs](https://github.com/llbbl/upkeep-rs) (Rust).

## Status

Pre-implementation. The scope is being specified; there is no code to run yet.

## Planned scope

- **Image freshness**: find image references whose tag has a newer release in
  the registry.
- **Pinning and lint**: flag `latest` and untagged images and a small set of
  Dockerfile problems.
- **Vulnerability audit**: normalize a scanner's findings into one JSON shape.

Written in Go.

## License

[MIT](./LICENSE)
