# escape=`
ARG VERSION=3.23
FROM alpine:$VERSION
COPY --from=busybox:1.37 `
    /bin/sh /bin/sh
FROM alpine:`$UNSET
