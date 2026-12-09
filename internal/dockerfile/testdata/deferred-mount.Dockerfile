FROM alpine:3.23
ARG UID=1000
RUN --mount=type=cache,uid=$UID,target=/cache echo ok
RUN --mount=type=bind,from=busybox:1.37,target=/$TARGET echo tools
