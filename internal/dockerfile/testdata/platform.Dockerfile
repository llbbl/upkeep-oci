ARG ARCH=arm64
FROM --platform=linux/$ARCH alpine:3.23
FROM --platform=$BUILDPLATFORM busybox:1.37
FROM --platform=$UNKNOWN scratch
FROM --platform=$UNKNOWN 0
