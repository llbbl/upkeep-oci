# Lint rules

`upkeep-oci lint` checks parsed Dockerfiles and Compose services offline.
The examples below show the instruction relevant to each check; findings name
the original file and line. A valid digest exempts an image from both pinning
checks; malformed digest suffixes do not establish a pin.

The `RUN` checks read shell commands without running them. They follow plain
command sequences joined by `&&`, `;`, `||` and pipes, and they do not model
control flow: a command reached only when a test succeeds, a `cd` that a
condition can skip, or a command hidden behind an unusual redirection may be
missed or attributed to the wrong directory. Treat a clean report as the
absence of the common mistakes, not as proof. A `RUN` longer than 256 KiB is
not checked.

## OCI001

**High.** Dockerfile image references must have a tag other than `latest`, or
a digest. An explicit version makes a base image upgrade easier to review.
Registry ports do not count as tags. This includes external `COPY --from` and
`RUN --mount=from` images, and excludes stage names and `scratch`.

Bad:

```dockerfile
FROM registry.example:5000/app
```

Good:

```dockerfile
FROM registry.example:5000/app:2.1
```

## OCI002

**Info.** A tagged image without a digest is mutable, in either a Dockerfile
or Compose service. A digest fixes the image content even if a tag is moved.
An explicit `latest` tag can produce both this finding and OCI001 or OCI010.

Bad:

```dockerfile
FROM alpine:3.21
```

Good (replace the illustrative digest with the image's actual digest):

```dockerfile
FROM alpine:3.21@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

## OCI003

**Moderate.** The final Dockerfile stage must contain a `USER` instruction.
Declaring the runtime user makes privilege choices visible in the Dockerfile.
The finding points at that stage's `FROM`, which is also the suppression target.
This check does not inspect users inherited from a remote base image or validate
the identity named in an explicit `USER`.

Bad:

```dockerfile
FROM alpine:3.21
CMD ["/app"]
```

Good:

```dockerfile
FROM alpine:3.21
USER 10001
CMD ["/app"]
```

## OCI004

**Moderate.** A single-stage Dockerfile installs a build toolchain using
`apt`, `apt-get`, `apk`, `yum` or `dnf`. Keeping compilers in a separate build
stage reduces runtime image size and installed software.
Recognized packages are `build-essential`, `build-base`, `gcc`, `g++`, `make`,
`cmake`, `clang`, `automake`, `autoconf`, `binutils`, `rustc`, `cargo`, `golang`
and `golang-go`, including version and architecture suffixes.

Bad:

```dockerfile
FROM alpine:3.21
RUN apk add build-base
```

Good:

```dockerfile
FROM alpine:3.21 AS build
RUN apk add build-base
FROM alpine:3.21
COPY --from=build /out/app /app
```

## OCI005

**Low.** `apt-get install` must include `--no-install-recommends`.
Avoiding recommended packages reduces unnecessary image contents.

Bad:

```dockerfile
RUN apt-get install -y curl
```

Good:

```dockerfile
RUN apt-get install -y --no-install-recommends curl
```

## OCI006

**Low.** After `apt-get update` or `apt-get install`, remove
`/var/lib/apt/lists` or its contents recursively in that same `RUN`.
`find /var/lib/apt/lists -mindepth 1 -delete` also counts; a `find` with a name
or other filter does not, and the directory must come before the options.
Deleting lists in a later layer leaves their bytes in the earlier layer.
`apt-get clean` alone does not remove package lists.
Cleanup on an `||` failure branch or in a concurrent pipeline does not count;
a quoted or escaped `*` is a literal filename, rather than list expansion.

Bad:

```dockerfile
RUN apt-get update
RUN rm -rf /var/lib/apt/lists/*
```

Good:

```dockerfile
RUN apt-get update && rm -rf /var/lib/apt/lists/*
```

## OCI007

**Moderate.** An `ADD` source is an HTTP, HTTPS, Git or SSH URL, or an SSH
source in `user@host:path` form.
Separating downloads from file copies makes network inputs easier to verify.

Bad:

```dockerfile
ADD https://example.org/app.tar /app/
```

Good:

```dockerfile
COPY app.tar /app/
```

## OCI008

**Low.** `pip install`, `pip3 install` and `python[3] -m pip install` must
include `--no-cache-dir`. Disabling the download cache avoids unnecessary
files in the image layer.

Bad:

```dockerfile
RUN pip install flask
```

Good:

```dockerfile
RUN pip install --no-cache-dir flask
```

## OCI009

**Low.** Use `npm ci` when `COPY` or `ADD` has already copied a
`package-lock.json` or `npm-shrinkwrap.json` in the current stage.
`npm ci` uses the locked dependency tree without updating the lockfile.
The copied destination must retain a recognized lockfile name in the
installation directory; `WORKDIR`, simple `cd` commands and `--prefix` are
tracked. Global installations do not use the local lockfile.
Source filename patterns such as `package*.json` count. This check applies
to `npm install` with no package arguments; explicit package additions are
left alone. Options with values, such as `--omit dev`, are supported.
Files inside copied directories and remote base images are not
inspected.

Bad:

```dockerfile
COPY package*.json ./
RUN npm install
```

Good:

```dockerfile
COPY package*.json ./
RUN npm ci
```

## OCI010

**High.** Compose service images must have a tag other than `latest`, or a
digest. Declaring a version makes service upgrades deliberate.

Bad:

```yaml
services:
  web:
    image: nginx:latest
```

Good:

```yaml
services:
  web:
    image: nginx:1.27
```

## Suppression and interpretation

Put `# upkeep-oci:ignore OCI005,OCI006` directly above the relevant
instruction, or above `image:` in Compose. IDs can be separated by spaces or
commas. Blank lines break adjacency. Suppressed findings are counted but
are absent from `findings` and do not affect `--fail-on`.

Unresolved image references are counted as skipped and receive no pinning
findings. Shell-form `RUN` commands are split into words at unquoted shell
operators; quoted text is not treated as a command. No variable expansion,
command substitution or command execution occurs. Unreadable shell syntax and
heredoc scripts receive no `RUN` findings; this is a static check, not a shell
interpreter. Exec-form `RUN` uses its parsed argument array directly.
