# Releasing

After the first release, a push to `main` runs the release policy tests and
examines conventional commits since the baseline: the highest
`vMAJOR.MINOR.PATCH` tag reachable from the pushed commit, each number without
leading zeros and at most nine digits. Other `v*` tags,
such as pre-releases, are ignored. If a release is due, the workflow pushes the
next tag and calls the release workflow directly. A version tag pushed by hand
also starts the release workflow.

The release workflow validates the tag as `vMAJOR.MINOR.PATCH`, checks out that
tag with full history, generates notes with git-cliff, and publishes a GitHub
release through GoReleaser. No version file or release commit is needed.

Tagging runs one job at a time, and so does publishing; a running job is never
cancelled. GitHub keeps only one waiting job per group, so if a third release
queues while one is publishing and one is waiting, the waiting publish job is
cancelled and its tag has no release. Re-run that cancelled job in GitHub
Actions.

## Version policy

- With no reachable release tag, automatic releases do nothing.
- `fix`, `perf` and `feat` commits bump the patch, both before and after 1.0.
- A breaking change marked with `!` after the commit type or scope, or with a
  `BREAKING CHANGE:` footer, bumps the minor while the major is zero and the
  major after 1.0. A breaking change takes precedence over ordinary changes.
- Other commit types and non-conventional subjects release nothing. No new
  commits also means no release.
- A computed tag must not already exist. A collision stops the workflow with an
  error.

For a change that should not release, use a nonbreaking subject such as
`docs: clarify usage`, `ci: adjust checks` or `chore: update tooling`. This
does not suppress earlier unreleased `fix`, `perf`, `feat` or breaking commits.

## Preview locally

Use git-cliff **2.14.2** and GoReleaser **2.17.0**, matching the workflows.

```sh
just next-version
just release-notes
just snapshot
```

`next-version` prints only the next tag, or nothing when no release is due.
`release-notes` prints notes for unreleased commits; `just changelog` prints the
complete changelog. `just test-release-policy` verifies the policy offline in
temporary repositories and is included in `just check`.

The snapshot command builds four archives in the ignored `dist/` directory,
for macOS and Linux on amd64 and arm64. Each archive contains `upkeep-oci`,
`LICENSE` and `README.md`; `checksums.txt` records their SHA-256 sums. Archive
names follow `upkeep-oci_<version>_<os>_<arch>.tar.gz`, without a leading `v` in
the version. The binary's `version --json` command reports the version, full commit
and commit date. A snapshot publishes nothing.

`scripts/install.sh` depends on these archive names and `checksums.txt`: it
selects exactly one version for the host platform, verifies the downloaded
archive's SHA-256, and installs only `upkeep-oci`. Keep the installer and its
fixture tests aligned with any change to the release asset names or checksums.

The Homebrew formula lives in
[llbbl/homebrew-tap](https://github.com/llbbl/homebrew-tap). A scheduled workflow
there regenerates it from the latest release once that release is a day old, and
it depends on the same archive names and `checksums.txt`.

## Bootstrap the first release

The owner decides when to publish the first release. Once the intended commit
has passed checks, push the first tag by hand:

```sh
git tag v0.1.0 <approved-commit>
git push origin refs/tags/v0.1.0
```

That tag starts the release workflow. Later qualifying pushes to `main` release
automatically. To retry publication of an existing tag, re-run its failed
release workflow in GitHub Actions.
