set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

# List the available recipes.
default: help

# List the available recipes.
help:
    @just --list

# Build the host binary with version, commit and UTC build date.
build:
    mkdir -p ./bin
    version="${VERSION:-$(git describe --tags --always --dirty)}"; \
    commit="$(git rev-parse HEAD)"; \
    date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
    GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go build -o ./bin/upkeep-oci -ldflags "-X github.com/llbbl/upkeep-oci/internal/cli.Version=$version -X github.com/llbbl/upkeep-oci/internal/cli.Commit=$commit -X github.com/llbbl/upkeep-oci/internal/cli.Date=$date" ./cmd/upkeep-oci

# Run the CLI, forwarding arguments unchanged.
[positional-arguments]
run *args:
    go run ./cmd/upkeep-oci "$@"

# Run all tests without cached results.
test:
    go test -count=1 ./...

# Run all tests with verbose output.
test-verbose:
    go test -count=1 -v ./...

# Check Go code for suspicious constructs.
vet:
    go vet ./...

# Run the configured Go linters.
lint:
    golangci-lint run

# Format all Go files.
format:
    gofmt -w .

# Report unformatted Go files and fail if any are found.
format-check:
    @files="$(gofmt -l .)"; \
    if [[ -n "$files" ]]; then \
        printf '%s\n' "$files" >&2; \
        exit 1; \
    fi

# Report module changes needed by tidy without modifying files.
tidy-check:
    go mod tidy -diff

# Run formatting, vet, lint, module, build and test checks in order.
check: format-check vet lint tidy-check build test test-release-policy test-subject-policy test-install

# Write coverage.out and print total test coverage.
coverage:
    go test -count=1 -coverprofile=./coverage.out ./...
    go tool cover -func=./coverage.out | tail -n 1

# Install the host binary to UPKEEP_OCI_INSTALL_DIR or ~/.local/bin.
install-local: build
    install_dir="${UPKEEP_OCI_INSTALL_DIR:-$HOME/.local/bin}"; \
    install -d "$install_dir"; \
    install -m 755 ./bin/upkeep-oci "$install_dir/upkeep-oci"

# Print the next release tag, or nothing when no release is due.
next-version:
    @bash ./scripts/release-version.sh

# Print the complete changelog.
changelog:
    git cliff --offline --no-exec --use-branch-tags

# Preview the notes for commits that have not been released.
release-notes:
    git cliff --offline --no-exec --use-branch-tags --unreleased --strip header

# Build release archives locally without publishing.
snapshot:
    goreleaser release --snapshot --clean

# Verify version policy using temporary repositories.
test-release-policy:
    bash ./scripts/release-version_test.sh

# Verify pull request subjects against the title policy.
test-subject-policy:
    bash ./scripts/check-subject_test.sh

# Verify the installer against local release fixtures.
test-install:
    sh ./scripts/install_test.sh
