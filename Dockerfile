# Le Videur — one static binary, nothing else in the image.
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/videur ./cmd/videur

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/tomblancdev/videur" \
      org.opencontainers.image.description="Le Videur — the bouncer: SSO-gated, time-boxed, audited firewall openings" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/videur /videur
VOLUME ["/data"]
USER 65532:65532
EXPOSE 8080
ENV VIDEUR_CONFIG=/etc/videur/config.yaml VIDEUR_DATA_DIR=/data
ENTRYPOINT ["/videur"]
