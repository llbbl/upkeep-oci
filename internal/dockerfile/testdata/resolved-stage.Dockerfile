ARG BASE=build
FROM alpine:3.23 AS build
FROM $BASE AS final
