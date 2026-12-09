ARG BASE=alpine:3.23
FROM scratch
ARG BASE
COPY --from=${BASE:-busybox:1.37} /bin/sh /bin/sh
