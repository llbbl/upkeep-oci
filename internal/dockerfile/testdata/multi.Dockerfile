FROM golang:1.27 AS build
RUN go build
FROM alpine:3.23 AS runtime
COPY --from=build /out /app
RUN --mount=type=bind,from=build,target=/src echo build
FROM runtime AS final
COPY --from=0 /out /other
RUN --mount=from=1,target=/src echo runtime
