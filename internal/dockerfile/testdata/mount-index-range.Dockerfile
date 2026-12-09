FROM alpine:3.23
RUN --mount=from=123,target=/src echo tools
