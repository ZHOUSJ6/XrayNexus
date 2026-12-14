FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS ui
WORKDIR /src/web
COPY web/package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-fund --no-audit
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src/ src/
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS deps
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

FROM deps AS build
COPY cmd/nexus/main.go cmd/nexus/
COPY cmd/nexus/static/mark.svg cmd/nexus/static/
COPY internal/xconfig/*.go internal/xconfig/
COPY internal/billing/*.go internal/billing/
COPY internal/hoststats/*.go internal/hoststats/
COPY internal/supervisor/*.go internal/supervisor/
COPY internal/classify/*.go internal/classify/
COPY internal/share/*.go internal/share/
COPY internal/archive/*.go internal/archive/
COPY internal/meter/*.go internal/meter/
COPY internal/central/*.go internal/central/*.sql internal/central/
COPY deploy/compose.go deploy/compose.yaml deploy/
COPY VERSION ./
COPY --from=ui /src/cmd/nexus/static/ cmd/nexus/static/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X main.version=$VERSION" -o /out/nexus ./cmd/nexus

FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.title="Xray Nexus" \
      org.opencontainers.image.description="Central console preview for node traffic reporting. Requires PostgreSQL." \
      org.opencontainers.image.version=$VERSION
COPY --from=deps /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/nexus /nexus
COPY deploy/NOTICES.txt /THIRD-PARTY-NOTICES.txt
USER 65532:65532
ENV NEXUS_LISTEN=:8080
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=4 CMD ["/nexus", "healthcheck"]
ENTRYPOINT ["/nexus"]
CMD ["server"]
