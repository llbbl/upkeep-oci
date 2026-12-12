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
  if [[ "$name" != no-head ]]; then
    commit -m 'chore: baseline'
  fi
  if [[ "$name" != no-head && "$name" != no-tags && "$name" != no-tags-breaking && "$name" != no-reachable-tags ]]; then
    git -C "$repo" tag v0.4.7
  fi
  case "$name" in
    no-head) expected_status=128 ;;
    no-tags) commit -m 'feat: first feature' ;;
    no-tags-breaking) commit -m 'feat!: first feature' ;;
    no-reachable-tags)
      other_branch_tag v9.0.0
      commit -m 'feat: first feature'
      ;;
    patch-fix|patch-perf)
      commit -m "${name#patch-}: ordinary change"
      expected=v0.4.8
      ;;
    feature-*)
      git -C "$repo" tag v0.5.3
      expected=v0.6.0
      case "$name" in
        feature-alone) commit -m 'feat: add image handling' ;;
        feature-scoped) commit -m 'feat(parser): add image handling' ;;
        feature-fix-first)
          commit -m 'fix: ordinary change'
          commit -m 'feat: add image handling'
          ;;
        feature-fix-last)
          commit -m 'feat: add image handling'
          commit -m 'fix: ordinary change'
          ;;
        feature-twice)
          commit -m 'feat: add image handling'
          commit -m 'feat: add another feature'
          ;;
        feature-side-parent)
          git -C "$repo" checkout --quiet -b side
          commit -m 'feat: add image handling'
          git -C "$repo" checkout --quiet main
          git -C "$repo" -c commit.gpgsign=false merge --quiet --no-ff side -m 'Merge side'
          ;;
        feature-marker)
          commit -m 'feat: add image handling'
          commit -m 'docs!: change contract'
          expected='' expected_status=1
          diagnostic="major releases are disabled; breaking marker in $(git -C "$repo" rev-parse --short HEAD)"
          ;;
        feature-limit)
          git -C "$repo" tag v0.999999999.3
          commit -m 'feat: add image handling'
          expected='' expected_status=1
          diagnostic='computed tag is out of range: v0.1000000000.0'
          ;;
        feature-collision)
          other_branch_tag v0.6.0
          commit -m 'feat: add image handling'
          expected='' expected_status=1
          diagnostic='computed tag already exists: v0.6.0'
          ;;
        feature-order)
          git -C "$repo" tag v0.9.9
          git -C "$repo" tag v0.10.0
          commit -m 'feat: add image handling'
          expected=v0.11.0
          ;;
        *) printf 'unknown case: %s\n' "$name" >&2; exit 1 ;;
      esac
      ;;
    fix-and-perf)
      commit -m 'fix: ordinary change'
      commit -m 'perf: speed up image handling'
      expected=v0.4.8
      ;;
    docs-feature-body)
      commit -m 'docs: describe image handling' -m 'feat: add image handling'
      ;;
    similar-feature|uppercase-feature|revert-feature)
      case "$name" in
        similar-feature) commit -m 'feature: x' ;;
        uppercase-feature) commit -m 'Feat: x' ;;
        revert-feature) commit -m 'revert: feat: x' ;;
      esac
      ;;
    skipped-feature)
      commit -m 'feat:'
      commit -m 'fix: ordinary change'
      expected=v0.4.8
      ;;
    major-tag|major-prerelease|major-only|major-high)
      if [[ "$name" == major-prerelease ]]; then
        git -C "$repo" tag v1-rc
        diagnostic='major releases are disabled; found tag v1-rc'
      elif [[ "$name" == major-high ]]; then
        git -C "$repo" tag v9.0.0
        diagnostic='major releases are disabled; found tag v9.0.0'
      else
        git -C "$repo" tag v1.0.0
        diagnostic='major releases are disabled; found tag v1.0.0'
      fi
      if [[ "$name" == major-only ]]; then
        git -C "$repo" tag -d v0.4.7 >/dev/null
      fi
      expected_status=1
      ;;
    breaking-bang|breaking-fix|breaking-docs|breaking-uppercase|breaking-footer|breaking-hyphen)
      case "$name" in
        breaking-bang) commit -m 'feat(api)!: change interface' ;;
        breaking-fix) commit -m 'fix!: change interface' ;;
        breaking-docs) commit -m 'docs!: change contract' ;;
        breaking-uppercase) commit -m 'FEAT!: change contract' ;;
        breaking-footer) commit -m 'fix: change interface' -m 'BREAKING CHANGE: new interface required' ;;
        breaking-hyphen) commit -m 'chore: change interface' -m 'BREAKING-CHANGE: new interface required' ;;
      esac
      expected_status=1
      diagnostic="major releases are disabled; breaking marker in $(git -C "$repo" rev-parse --short HEAD)"
      ;;
    breaking-earlier)
      commit -m 'feat!: change interface'
      diagnostic="major releases are disabled; breaking marker in $(git -C "$repo" rev-parse --short HEAD)"
      commit -m 'docs: ordinary change'
      expected_status=1
      ;;
    breaking-merge)
      git -C "$repo" checkout --quiet -b side
      commit -m 'chore: branch change'
      git -C "$repo" checkout --quiet main
      git -C "$repo" -c commit.gpgsign=false merge --quiet --no-ff side \
        -m 'Merge side' -m 'BREAKING CHANGE: new interface required'
      expected_status=1
      diagnostic="major releases are disabled; breaking marker in $(git -C "$repo" rev-parse --short HEAD)"
      ;;
    breaking-side-parent)
      git -C "$repo" checkout --quiet -b side
      commit -m 'fix!: side branch contract'
      diagnostic="major releases are disabled; breaking marker in $(git -C "$repo" rev-parse --short HEAD)"
      git -C "$repo" checkout --quiet main
      git -C "$repo" -c commit.gpgsign=false merge --quiet --no-ff side -m 'Merge side'
      expected_status=1
      ;;
    bang-in-description)
      commit -m 'fix: handle ! in names'
      expected=v0.4.8
      ;;
    unanchored-footer)
      commit -m 'fix: ordinary change' -m 'this is not a BREAKING CHANGE: really'
      expected=v0.4.8
      ;;
    lowercase-footer)
      commit -m 'fix: ordinary change' -m 'breaking change: new interface'
      expected=v0.4.8
      ;;
    breaking-at-baseline|breaking-before-baseline)
      git -C "$repo" tag -d v0.4.7 >/dev/null
      commit -m 'feat!: already released' -m 'BREAKING CHANGE: already released'
      if [[ "$name" == breaking-before-baseline ]]; then
        commit -m 'chore: release baseline'
      fi
      git -C "$repo" tag v0.4.7
      commit -m 'fix: ordinary change'
      expected=v0.4.8
      ;;
    other-*) commit -m "${name#other-}: routine change" ;;
    nonconventional) commit -m 'Update image handling' ;;
    no-commits) ;;
    scoped-fix)
      commit -m 'fix(parser): correct image handling'
      expected=v0.4.8
      ;;
    manual-minor)
      commit -m 'feat: previous release'
      git -C "$repo" tag v0.5.0
      commit -m 'fix: new change'
      expected=v0.5.1
      ;;
    aliased-baseline)
      git -C "$repo" tag v0.5.0
      git -C "$repo" tag v0.6.0
      commit -m 'fix: new change'
      expected=v0.6.1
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
      diagnostic='computed tag already exists: v0.4.8'
      ;;
    prerelease-alias)
      git -C "$repo" tag v0.5.0-rc.1
      commit -m "fix: ordinary change"
      expected=v0.4.8
      ;;
    prerelease-nearer)
      commit -m "feat: release candidate"
      git -C "$repo" tag v0.5.0-rc.1
      commit -m "chore: routine change"
      expected=v0.5.0
      ;;
    prerelease-only|partial-version|zero-baseline)
      git -C "$repo" tag -d v0.4.7 >/dev/null
      case "$name" in
        prerelease-only) git -C "$repo" tag v0.5.0-rc.1 ;;
        partial-version) git -C "$repo" tag v0.5 ;;
        zero-baseline) git -C "$repo" tag v0.0.0; expected=v0.1.0 ;;
      esac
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
    oversized-field)
      git -C "$repo" tag v0.4.9223372036854775807
      git -C "$repo" tag v0.4.1000000000
      git -C "$repo" tag v0.1000000000.0
      commit -m "fix: ordinary change"
      expected=v0.4.8
      ;;
    minor-limit|patch-limit)
      if [[ "$name" == minor-limit ]]; then
        git -C "$repo" tag v0.999999999.3
        expected=v0.999999999.4
      else
        git -C "$repo" tag v0.4.999999998
        expected=v0.4.999999999
      fi
      commit -m 'fix: ordinary change'
      ;;
    field-limit)
      git -C "$repo" tag v0.4.999999999
      commit -m "fix: ordinary change"
      expected_status=1
      diagnostic='computed tag is out of range: v0.4.1000000000'
      ;;
    leading-zero)
      git -C "$repo" tag v00.5.0
      git -C "$repo" tag v0.05.0
      git -C "$repo" tag v0.5.00
      commit -m "fix: ordinary change"
      expected=v0.4.8
      ;;
    breaking-before-lower-tag)
      git -C "$repo" tag v0.6.0
      commit -m "fix!: new contract"
      diagnostic="major releases are disabled; breaking marker in $(git -C "$repo" rev-parse --short HEAD)"
      git -C "$repo" tag v0.4.8
      commit -m "chore: routine change"
      expected_status=1
      ;;
    minor-order|patch-order)
      if [[ "$name" == minor-order ]]; then
        git -C "$repo" tag v0.9.9
        git -C "$repo" tag v0.10.0
        expected=v0.10.1
      else
        git -C "$repo" tag v0.4.9
        git -C "$repo" tag v0.4.10
        expected=v0.4.11
      fi
      commit -m "fix: ordinary change"
      ;;
    *) printf 'unknown case: %s\n' "$name" >&2; exit 1 ;;
  esac

  if (cd "$repo" && "$BASH" "$policy") >"$tmp/stdout" 2>"$tmp/stderr"; then
    actual_status=0
  else
    actual_status=$?
  fi
  : > "$tmp/expected"
  if [[ -n "$expected" ]]; then
    printf '%s\n' "$expected" > "$tmp/expected"
  fi
  if [[ "$actual_status" != "$expected_status" ]] || ! cmp -s "$tmp/expected" "$tmp/stdout" ||
    { [[ -n "$diagnostic" ]] && ! grep -Fxq "release-version: $diagnostic" "$tmp/stderr"; }; then
    printf '%s: expected status %s and tag [%s], got status %s and stdout:\n' \
      "$name" "$expected_status" "$expected" "$actual_status" >&2
    cat "$tmp/stdout" "$tmp/stderr" >&2
    exit 1
  fi
  printf 'PASS %s\n' "$name"
}

cases=(no-head no-tags no-tags-breaking no-reachable-tags patch-fix patch-perf
  feature-alone feature-scoped feature-fix-first feature-fix-last feature-twice
  feature-side-parent feature-marker feature-limit feature-collision feature-order
  fix-and-perf docs-feature-body similar-feature uppercase-feature revert-feature skipped-feature
  major-tag major-prerelease major-only major-high
  breaking-bang breaking-fix breaking-docs breaking-uppercase breaking-footer breaking-hyphen
  breaking-earlier breaking-merge breaking-side-parent bang-in-description unanchored-footer lowercase-footer
  breaking-at-baseline breaking-before-baseline
  other-chore other-docs other-ci other-test other-refactor other-build other-style other-custom
  nonconventional no-commits scoped-fix manual-minor foreign-tag
  aliased-baseline collision prerelease-alias prerelease-nearer
  prerelease-only partial-version zero-baseline released-feature highest-not-nearest minor-order patch-order
  oversized-field field-limit minor-limit patch-limit leading-zero
  breaking-before-lower-tag)
for name in "${cases[@]}"; do
  if [[ -z "${1:-}" || "$1" == "$name" ]]; then
    run_case "$name"
  fi
done
