FROM alpine:3.23
RUN <<EOF
echo 'FROM fake:99'
COPY --from=fake:99 /a /b
EOF
COPY --from=busybox:1.37 /bin/sh /bin/sh
