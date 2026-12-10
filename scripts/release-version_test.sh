#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
policy="$script_dir/release-version.sh"
expected_cliff='git-cliff 2.14.2'
actual_cliff=$(git cliff --version)
if [[ "$actual_cliff" != "$expected_cliff" ]]; then
  printf 'expected %s, found %s\n' "$expected_cliff" "$actual_cliff" >&2
  exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/upkeep-oci-release-policy.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
# Ignore workstation hooks, signing and identity settings in these isolated repos.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME='Release policy test' GIT_COMMITTER_NAME='Release policy test'
export GIT_AUTHOR_EMAIL=release@example.invalid GIT_COMMITTER_EMAIL=release@example.invalid

commit() {
  git -C "$repo" -c commit.gpgsign=false commit --quiet --allow-empty "$@"
}

other_branch_tag() {
  git -C "$repo" checkout --quiet -b side
  commit -m 'chore: unrelated branch'
  git -C "$repo" tag "$1"
  git -C "$repo" checkout --quiet main
}

run_case() {
  local name=$1 expected='' expected_status=0 actual_status=0 diagnostic=''
  local repo="$tmp/$name"
  git -c init.defaultBranch=main init --quiet "$repo"
  git -C "$repo" config core.hooksPath /dev/null
  commit -m 'chore: baseline'
  if [[ "$name" != no-tags && "$name" != no-reachable-tags ]]; then
    git -C "$repo" tag v0.4.7
  fi
  case "$name" in
    no-tags) commit -m 'feat: first feature' ;;
    no-reachable-tags)
      other_branch_tag v9.0.0
      commit -m 'feat: first feature'
      ;;
    pre1-fix|pre1-perf|pre1-feat)
      commit -m "${name#pre1-}: ordinary change"
      expected=v0.4.8
      ;;
    post1-fix|post1-perf|post1-feat)
      git -C "$repo" tag v1.2.3
      git -C "$repo" tag -d v0.4.7 >/dev/null
      commit -m "${name#post1-}: ordinary change"
      expected=v1.2.4
      ;;
    pre1-breaking-bang|pre1-breaking-footer|pre1-breaking-other)
      case "$name" in
        *bang) commit -m 'feat(api)!: change interface' ;;
        *footer) commit -m 'fix: change interface' -m 'BREAKING CHANGE: new interface required' ;;
        *other) commit -m 'docs!: change contract' ;;
      esac
      expected=v0.5.0
      ;;
    prezero-breaking)
      git -C "$repo" tag v0.0.7
      git -C "$repo" tag -d v0.4.7 >/dev/null
      commit -m 'fix!: change contract'
      expected=v0.1.0
      ;;
    post1-breaking-bang|post1-breaking-footer)
      git -C "$repo" tag v1.2.3
      git -C "$repo" tag -d v0.4.7 >/dev/null
      case "$name" in
        *bang) commit -m 'refactor!: change interface' ;;
        *footer) commit -m 'chore: change interface' -m 'BREAKING CHANGE: new interface required' ;;
      esac
      expected=v2.0.0
      ;;
    other-*) commit -m "${name#other-}: routine change" ;;
    nonconventional) commit -m 'Update image handling' ;;
    no-commits) ;;
    mixed-breaking)
      commit -m 'feat: ordinary change'
      commit -m 'ci: adjust workflow'
      commit -m 'fix!: change contract'
      expected=v0.5.0
      ;;
    scoped-fix)
      commit -m 'fix(parser): correct image handling'
      expected=v0.4.8
      ;;
    latest-reachable)
      commit -m 'feat: previous release'
      git -C "$repo" tag v0.6.0
      commit -m 'fix: new change'
      expected=v0.6.1
      ;;
    aliased-baseline)
      git -C "$repo" tag v1.2.3
      git -C "$repo" tag v1.5.0
      git -C "$repo" tag -d v0.4.7 >/dev/null
      commit -m 'fix: new change'
      expected=v1.5.1
      ;;
    foreign-tag)
      other_branch_tag v9.0.0
      commit -m 'fix: ordinary change'
      expected=v0.4.8
      ;;
    collision)
      other_branch_tag v0.4.8
      commit -m 'fix: ordinary change'
      expected_status=1
      diagnostic='computed tag already exists'
      ;;
    prerelease-alias)
      git -C "$repo" tag v0.4.7-rc.1
      commit -m "fix: ordinary change"
      expected=v0.4.8
      ;;
    prerelease-nearer)
      commit -m "feat: release candidate"
      git -C "$repo" tag v0.5.0-rc.1
      commit -m "chore: routine change"
      expected=v0.4.8
      ;;
    prerelease-only|partial-version)
      git -C "$repo" tag -d v0.4.7 >/dev/null
      if [[ "$name" == prerelease-only ]]; then git -C "$repo" tag v0.5.0-rc.1; else git -C "$repo" tag v1; fi
      commit -m "feat: ordinary change"
      ;;
    released-feature)
      commit -m "feat: already released"
      git -C "$repo" tag v0.5.0
      commit -m "chore: routine change"
      ;;
    highest-not-nearest)
      git -C "$repo" tag v0.6.0
      commit -m "fix: hotfix on the older line"
      git -C "$repo" tag v0.4.8
      commit -m "fix: ordinary change"
      expected=v0.6.1
      ;;
    major-order)
      git -C "$repo" tag v1.2.0
      git -C "$repo" tag v0.30.0
      git -C "$repo" tag v10.0.0
      git -C "$repo" tag v9.9.9
      commit -m "fix: ordinary change"
      expected=v10.0.1
      ;;
    oversized-field)
      git -C "$repo" tag v0.4.9223372036854775807
      git -C "$repo" tag v0.4.1000000000
      git -C "$repo" tag v0.1000000000.0
      git -C "$repo" tag v1000000000.0.0
      commit -m "fix: ordinary change"
      expected=v0.4.8
      ;;
    major-limit|minor-limit)
      if [[ "$name" == major-limit ]]; then git -C "$repo" tag v999999999.2.3; else git -C "$repo" tag v0.999999999.3; fi
      commit -m "fix!: change contract"
      expected_status=1
      diagnostic="computed tag is out of range"
      ;;
    field-limit)
      git -C "$repo" tag v0.4.999999999
      commit -m "fix: ordinary change"
      expected_status=1
      diagnostic="computed tag is out of range"
      ;;
    leading-zero)
      git -C "$repo" tag -d v0.4.7 >/dev/null
      git -C "$repo" tag v01.2.3
      git -C "$repo" tag v1.02.3
      git -C "$repo" tag v1.2.03
      commit -m "fix: ordinary change"
      ;;
    breaking-before-lower-tag)
      git -C "$repo" tag v0.6.0
      commit -m "fix!: new contract"
      git -C "$repo" tag v0.4.8
      commit -m "chore: routine change"
      expected=v0.7.0
      ;;
    numeric-order)
      git -C "$repo" tag v0.4.9
      git -C "$repo" tag v0.10.9
      git -C "$repo" tag v0.10.10
      git -C "$repo" tag v0.9.30
      commit -m "fix: ordinary change"
      expected=v0.10.11
      ;;
    *) printf 'unknown case: %s\n' "$name" >&2; exit 1 ;;
  esac

  if (cd "$repo" && bash "$policy") >"$tmp/stdout" 2>"$tmp/stderr"; then
    actual_status=0
  else
    actual_status=$?
  fi
  : > "$tmp/expected"
  if [[ -n "$expected" ]]; then
    printf '%s\n' "$expected" > "$tmp/expected"
  fi
  if [[ "$actual_status" != "$expected_status" ]] || ! cmp -s "$tmp/expected" "$tmp/stdout" ||
    { [[ -n "$diagnostic" ]] && ! grep -Fq "$diagnostic" "$tmp/stderr"; }; then
    printf '%s: expected status %s and tag [%s], got status %s and stdout:\n' \
      "$name" "$expected_status" "$expected" "$actual_status" >&2
    cat "$tmp/stdout" "$tmp/stderr" >&2
    exit 1
  fi
  printf 'PASS %s\n' "$name"
}

cases=(no-tags no-reachable-tags pre1-fix pre1-perf pre1-feat
  post1-fix post1-perf post1-feat pre1-breaking-bang pre1-breaking-footer
  pre1-breaking-other prezero-breaking post1-breaking-bang post1-breaking-footer
  other-chore other-docs other-ci other-test other-refactor other-build other-style other-custom
  nonconventional no-commits mixed-breaking scoped-fix latest-reachable foreign-tag
  aliased-baseline collision prerelease-alias prerelease-nearer
  prerelease-only partial-version released-feature highest-not-nearest major-order numeric-order
  oversized-field field-limit major-limit minor-limit leading-zero
  breaking-before-lower-tag)
for name in "${cases[@]}"; do
  if [[ -z "${1:-}" || "$1" == "$name" ]]; then
    run_case "$name"
  fi
done
