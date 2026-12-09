FROM scratch AS build
COPY --from=1 /src /dst
RUN --mount=from=tools,target=/src echo tools
FROM busybox:1.37 AS tools
