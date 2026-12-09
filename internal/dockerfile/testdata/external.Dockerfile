FROM scratch
COPY --from=busybox:1.37 /bin/sh /bin/sh
RUN --mount=type=bind,from=ghcr.io/acme/tools:2,target=/tools echo tools
RUN --mount=type=cache,target=/cache --mount=from=alpine:3.23,target=/src --mount=from=busybox:1.37,target=/bin echo many
