ARG VERSION=3.23
FROM alpine:$VERSION AS base
ARG VERSION=9
ARG LOCAL=busybox:1.37
COPY --from=$LOCAL /bin/sh /bin/sh
FROM alpine:$VERSION
ARG VERSION
RUN --mount=from=busybox:1.37,target=/src echo tools
FROM alpine:$LOCAL
