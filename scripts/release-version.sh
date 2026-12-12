#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
config="$script_dir/../cliff.toml"
# Nine digits per field keep the arithmetic far from overflow.
release='^v0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'

git rev-parse --verify HEAD >/dev/null
major_tag=$(git tag --merged HEAD --list 'v[1-9]*' | sed -n '1p')
if [[ -n "$major_tag" ]]; then
  printf 'release-version: major releases are disabled; found tag %s\n' "$major_tag" >&2
  exit 1
fi
# The baseline is the highest release reachable from HEAD, not the nearest tag: a
# pre-release or an older hotfix tag can sit closer to HEAD than the last release.
latest=$(git tag --merged HEAD --list 'v*' | { grep -E "$release" || true; } |
  sort -t. -k2,2n -k3,3n | tail -n 1)
[[ "$latest" =~ $release ]] || exit 0
minor=${BASH_REMATCH[1]} patch=${BASH_REMATCH[2]}

breaking_subject='^[A-Za-z]+(\([^)]*\))?!:'
breaking_line=$'(^|\n)BREAKING[ -]CHANGE:'
commits=$(git rev-list "$latest..HEAD")
for hash in $commits; do
  message=$(git show --no-patch --format=%B "$hash")
  subject=${message%%$'\n'*}
  if [[ "$subject" =~ $breaking_subject || "$message" =~ $breaking_line ]]; then
    printf 'release-version: major releases are disabled; breaking marker in %s\n' \
      "$(git rev-parse --short "$hash")" >&2
    exit 1
  fi
done

# git-cliff classifies the commits so a release is due exactly when its notes are not empty.
changes=$(git cliff --config "$config" --offline --no-exec \
  "$latest..HEAD" --strip all --body \
  '{% for commit in commits %}{% if commit.group == "Features" %}F{% else %}R{% endif %}{% endfor %}')
[[ -n "$changes" ]] || exit 0

if [[ "$changes" == *F* ]]; then
  minor=$((minor + 1)) patch=0
else
  patch=$((patch + 1))
fi
next="v0.$minor.$patch"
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
