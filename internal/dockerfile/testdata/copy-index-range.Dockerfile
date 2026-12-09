FROM alpine:3.23
COPY --from=123 /src /dst
