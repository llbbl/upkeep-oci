ARG HOST=__REGISTRY__
ARG VERSION
FROM ${HOST}/postgres:1.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS database
FROM ${HOST}/patch:1.0.0 AS build
COPY --from=__REGISTRY__/minor:1.0 /app /app
FROM ${HOST}/variant:1-alpine3.20 AS variant
FROM ${HOST}/current:1 AS current
FROM ${HOST}/stable:latest AS stable
FROM ${HOST}/untagged AS untagged
FROM ${HOST}/app:${VERSION}
