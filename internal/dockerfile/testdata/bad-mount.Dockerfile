FROM alpine:3.23
RUN --mount=type=bind,from=busybox:1.37,mystery=true echo tools
