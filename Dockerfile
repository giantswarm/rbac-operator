FROM gsoci.azurecr.io/giantswarm/alpine:3.25.0

RUN apk add --no-cache ca-certificates

ARG TARGETARCH
COPY rbac-operator-linux-${TARGETARCH} /rbac-operator

ENTRYPOINT ["/rbac-operator"]
