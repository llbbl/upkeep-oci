FROM alpine:3.23
FROM 0
COPY --from=0 /src /dst
RUN --mount=from=0,target=/src echo hello
