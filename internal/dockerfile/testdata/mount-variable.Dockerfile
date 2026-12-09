FROM alpine:3.23
ARG BASE=busybox:1.37
RUN --mount=from=$BASE,target=/src echo tools
