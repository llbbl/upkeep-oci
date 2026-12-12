# Releasing

After the first release, a push to `main` runs the release policy tests and
examines commits since the highest reachable `v0.MINOR.PATCH` release tag.
Minor and patch numbers have no leading zeros and at most nine digits.
Major releases are disabled. A breaking marker anywhere in the unreleased
range fails automatic release; it never raises the version. If a release
is due, the workflow pushes the next tag and calls the release workflow
directly. A version tag pushed by hand also starts the release workflow.

The release workflow validates the tag as `v0.MINOR.PATCH`, checks out that
tag with full history, generates notes with git-cliff, and publishes a GitHub
release through GoReleaser. No version file or release commit is needed.

Tagging runs one job at a time, and so does publishing; a running job is never
cancelled. GitHub keeps only one waiting job per group, so if a third release
queues while one is publishing and one is waiting, the waiting publish job is
cancelled and its tag has no release. Re-run that cancelled job in GitHub
Actions.

## Version policy

- With no reachable release tag, automatic releases do nothing.
- A `feat` commit releases the next minor with patch zero. It takes precedence
  over any `fix` or `perf` commits in the same unreleased range.
- `fix` and `perf` commits release the next patch when there is no `feat`.
- A subject marked with `!` after an alphabetic commit type or optional scope,
  or a message line starting with `BREAKING CHANGE:` or `BREAKING-CHANGE:`,
  stops automatic release with an error, including in merge messages and
  commit types that would otherwise release nothing.
- Tags beginning with `v1` through `v9` cannot be created in this repository.
  The release script also refuses any such tag reachable from the current
  commit. Other tags outside the release grammar, such as pre-releases, are
  ignored when choosing the baseline.
- Other commit types and non-conventional subjects release nothing. No new
  commits also means no release.
- A computed tag must not already exist. A collision stops the workflow with an
  error.

Merges are squash-only, and the pull request title becomes the commit subject
that decides a release. `scripts/check-subject.sh` checks titles on every pull
request.

For a change that should not release, use a subject such as
`docs: clarify usage`, `ci: adjust checks` or `chore: update tooling`. This
does not suppress earlier unreleased `fix`, `perf` or `feat` commits, or clear
an earlier breaking marker.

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

## Tag a release by hand

The owner publishes the first release by hand. Once the intended commit has
passed checks, push the first tag:

```sh
git tag v0.1.0 <approved-commit>
git push origin refs/tags/v0.1.0
```

That tag starts the release workflow. Later qualifying pushes to `main` release
minor or patch versions automatically.

If a breaking marker has reached `main`, push the next `v0.Y.Z` tag by hand on
a later commit after checks pass, using the same two commands with that tag.
Automatic release then scans only commits after the new baseline, so the
earlier marker no longer blocks it. To retry publication of an existing tag,
re-run its failed release workflow in GitHub Actions.
