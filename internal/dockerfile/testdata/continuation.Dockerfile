# syntax=docker/dockerfile:1

# base
FROM \
    alpine:3.23 AS base

# external copy
COPY --from=busybox:1.37 \
    /bin/sh /bin/sh
RUN --mount=type=bind,\
from=ghcr.io/acme/tools:2,target=/tools \
echo tools
