ARG V=1
FROM alpine:${V:-x\}$UNUSED}
FROM alpine:${V:-'x}$UNUSED'}
FROM alpine:${V:-"x}$UNUSED"}
FROM alpine:${V:-"${OTHER:-x}-$UNUSED"}
