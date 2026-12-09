# Image tags and update suggestions

Image references keep their registry, repository, tag and digest. A short name
such as `node` means `docker.io/library/node`; `qdrant/qdrant` means
`docker.io/qdrant/qdrant`. No tag is silently added. Registry ports are preserved,
and `image:tag@sha256:…` keeps both the tag and the digest. IPv6 registry
addresses use brackets, for example `[::1]:5000/app:dev`. A bare 64-character lower-case
hexadecimal string is an image ID, not a name, and is rejected. Shortened references
always retain the original destination, including when a Docker Hub repository
name such as `localhost/app` would otherwise look like a different registry.
Empty references,
whitespace, upper-case repository names and malformed digests are rejected.

Updates preserve the style of the tag you use:

- Versions have one to four numeric components, compared as numbers: `1.10`
  is newer than `1.9`. Calendar versions follow the same rule.
- Suggestions keep exactly the same number of components. `22` can suggest
  `24`, and `22.11` can suggest `24.1`, but neither suggests `24.1.0`.
- Tags with a leading `v` only suggest tags with a leading `v`.
- Variants stay in the same family. `alpine3.20` and `alpine3.21` belong to
  `alpine`; `bookworm`, `slim-bookworm`, `slim` and no variant are separate
  families. A family's trailing numeric version is compared separately.
  Suggestions preserve whether the variant has a version: `alpine` only
  suggests `alpine`, while `alpine3.20` only suggests versioned `alpine` variants.
  A numeric-only suffix such as `-42` is a distinct variant; it does not share
  the family of a bare tag.
- The highest main version wins, then the highest variant version for that
  main version. A main-version update may also change the variant version;
  that change is reported separately and does not change its classification.
- When only the variant version increases, the update is classified `variant`.
  A lower or equal variant version alone is not an update. A family without
  its own version, such as `bookworm`, cannot have a variant-only update.
- Stable tags never suggest prereleases, including `rc`, `beta`, `alpha`,
  `dev`, `nightly` and `preview` suffixes. If you already use a prerelease,
  suggestions may include a newer prerelease of the same main version or a
  stable release. Variants and precision still have to match.
- Prereleases progress from `dev` through `nightly`, `alpha`, `beta`, `preview`
  and `rc`, with numeric suffixes compared numerically. A stable release is
  newer than a prerelease of the same version. A same-version prerelease
  update or promotion to stable is classified `patch`.
- Tags without a leading numeric version, such as `latest`, `stable`,
  `bookworm`, `lts` and `edge`, are unversioned and never compared. Bare
  hexadecimal hashes containing letters are also left unversioned. A tag made
  entirely of decimal digits is treated as a numeric version, even if it could
  also be a hash: `20261208` follows the ordinary numeric comparison rules.
  Leading zeroes do not make numerically equal versions different; changing
  `alpine3.020` to `alpine3.20` alone is not a variant-version change.

For main-version updates, the first differing component determines the
classification: `major` for the first, `minor` for the second, and `patch`
for the third or fourth. A candidate equal to or older than the current tag
is never suggested.

| Current tag | Available candidate | Result |
| --- | --- | --- |
| `22-alpine3.20` | `24-alpine3.21` | Major; variant version `3.20` → `3.21` |
| `22-alpine3.20` | `22-alpine3.21` | Variant; variant version `3.20` → `3.21` |
| `22-alpine3.20` | `22-alpine3.19` | No update |
| `1.22-alpine` | `1.27-alpine3.25` | Variant gains a version; not suggested |
| `1.22-alpine3.19` | `1.27-alpine` | Variant loses its version; not suggested |
| `17.5-bookworm` | `17.6-bookworm` | Minor |
| `17.5-bookworm` | `18.1-slim-bookworm` | Different family; not suggested |
| `3.13-slim` | `3.14-slim` | Minor |
| `v1.18.1` | `v1.18.2` | Patch |
| `v1.18.1` | `1.19.0` | Different prefix; not suggested |
| `1.27` | `1.28.0` | Different precision; not suggested |
| `8` | `9` | Major |
| `24.04` | `24.10` | Minor |
| `2024.11.1` | `2024.11.2` | Patch |
| `1.2.3.4` | `1.2.3.5` | Patch |
| `1.9` | `1.10` | Minor |
| `1.2` | `1.3-rc1` | Prerelease; not suggested |
| `1.2-rc9` | `1.2-rc10` | Patch |
| `1.2-rc1` | `1.3-rc1` | Different prerelease version; not suggested |
| `1.2-rc1` | `1.2` | Patch; promoted to stable |
| `latest` | `24` | Unversioned; not compared |
| `deadbeef` | `24` | Hash; not compared |
