# Use distroless as minimal base image to package the rbac-operator binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM gcr.io/distroless/static:nonroot
ARG TARGETARCH

COPY rbac-operator-linux-${TARGETARCH} /rbac-operator

ENTRYPOINT ["/rbac-operator"]
