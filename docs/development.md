# Development

Install Go 1.26.11 or later (`mise.toml` pins the version used locally; CI takes it from `go.mod`), `just` and golangci-lint v2. The recipes and linter
configuration were checked with just 1.46.0 and golangci-lint 2.14.0. Tests run
offline without Docker or scanners.

CI runs `just check` on every pull request and push to `main`, using Go from
`go.mod`, just 1.46.0 and golangci-lint 2.14.0. The linter stays on the v2 line
used by `.golangci.yml`. Use `go version`, `just --version` and
`golangci-lint version` to compare your local tools with CI. The module check
uses `go mod tidy -diff` and fails if `go.mod` or `go.sum` needs to change.
The checks run in order: formatting, vet, lint, module drift, build and tests.

Run recipes from the repository root. `just` and `just help` list them.

| Recipe | Purpose |
| --- | --- |
| `just build` | Build `./bin/upkeep-oci` for the host with build metadata. |
| `just run [args...]` | Run the CLI with the supplied arguments. |
| `just test` | Run all tests without cached results. |
| `just test-verbose` | Run all tests with verbose output. |
| `just vet` | Run Go's static checks. |
| `just lint` | Run the standard linters plus misspell and unconvert. |
| `just format` | Format all Go files. |
| `just format-check` | Report unformatted files and fail if any are found. |
| `just tidy-check` | Report needed module changes without modifying files. |
| `just check` | Run formatting, vet, lint, module, build and test checks in order. |
| `just coverage` | Write the ignored `coverage.out` profile and print the total. |
| `just install-local` | Build and install to `UPKEEP_OCI_INSTALL_DIR` or `~/.local/bin`. |

Run `just check` before opening a pull request:

```sh
just check
just run version --json
```

`just build` and `just install-local` stamp the version from
`git describe --tags --always --dirty`, the full commit hash and the UTC build
date. Set `VERSION` to override the version stamp:

```sh
VERSION=1.0.0 just build
./bin/upkeep-oci version --json
```

Both recipes target the Go toolchain's host OS and architecture, even when
`GOOS` or `GOARCH` is set.

`just run` uses development metadata (`dev`, no commit or date).
`cmd/upkeep-oci` is the entry point; `internal/cli` defines commands and flags.
`internal/output` owns stream routing, logging, JSON and exit status decisions.
Command tests inject buffers and execute the command tree in-process.
