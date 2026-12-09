# Development

Install Go 1.25 or later. The checks also use `golangci-lint` with its default
configuration. Tests run offline without Docker or scanners.

```sh
go build ./...
go run ./cmd/upkeep-oci version
go run ./cmd/upkeep-oci version --json
go test ./...
go vet ./...
golangci-lint run
```

Build metadata defaults to `dev` with no commit or date. Supply it at build time:

```sh
go build -o ./bin/upkeep-oci -ldflags "-X github.com/llbbl/upkeep-oci/internal/cli.Version=1.0.0 -X github.com/llbbl/upkeep-oci/internal/cli.Commit=abc123 -X github.com/llbbl/upkeep-oci/internal/cli.Date=2026-12-08" ./cmd/upkeep-oci
```

`cmd/upkeep-oci` is the entry point; `internal/cli` defines commands and flags.
`internal/output` owns stream routing, logging, JSON and exit status decisions.
Command tests inject buffers and execute the command tree in-process.
