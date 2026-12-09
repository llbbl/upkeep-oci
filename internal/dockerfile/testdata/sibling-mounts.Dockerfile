FROM alpine:3.23
ARG TARGET=/cache
RUN --mount=type=cache,target=$TARGET --mount=type=secret,id=token,target=/run/secret echo ok
