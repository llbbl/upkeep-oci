#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
config="$script_dir/../cliff.toml"
# Nine digits per field keep the arithmetic far from overflow.
release='^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'

git rev-parse --verify HEAD >/dev/null
# The baseline is the highest release reachable from HEAD, not the nearest tag: a
# pre-release or an older hotfix tag can sit closer to HEAD than the last release.
latest=$(git tag --merged HEAD --list 'v*' | { grep -E "$release" || true; } |
  sort -t. -k1.2,1n -k2,2n -k3,3n | tail -n 1)
[[ "$latest" =~ $release ]] || exit 0
major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}

# git-cliff classifies the commits so a release is due exactly when its notes are not empty.
changes=$(git cliff --config "$config" --offline --no-exec \
  "$latest..HEAD" --strip all --body \
  '{% for commit in commits %}{% if commit.breaking %}B{% else %}R{% endif %}{% endfor %}')
[[ -n "$changes" ]] || exit 0

if [[ "$changes" != *B* ]]; then
  patch=$((patch + 1))
elif [[ "$major" == 0 ]]; then
  minor=$((minor + 1)) patch=0
else
  major=$((major + 1)) minor=0 patch=0
fi
next="v$major.$minor.$patch"
if [[ ! "$next" =~ $release ]]; then
  printf "release-version: computed tag is out of range: %s\n" "$next" >&2
  exit 1
fi
# It can only exist on a commit HEAD does not contain, so the histories have diverged.
if git show-ref --verify --quiet "refs/tags/$next"; then
  printf 'release-version: computed tag already exists: %s\n' "$next" >&2
  exit 1
fi
printf '%s\n' "$next"
