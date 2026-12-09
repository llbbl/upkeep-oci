ARG NODE_VERSION=22-alpine
FROM node:${NODE_VERSION} AS build
COPY --from=busybox:1.37 /bin/busybox /bin/busybox
FROM alpine:3.21
