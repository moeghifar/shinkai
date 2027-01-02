# Hardened image for shinkai. Build: docker build --build-arg APP_VERSION=$(git describe --tags --always) -t shinkai .
# Base images are pinned by digest; bump them deliberately.
FROM cgr.dev/chainguard/go:latest@sha256:6f5816885d51695ea2bc2713a1bee2d411071267c8f9d5375900974a4124cda2 AS builder

WORKDIR /workdir

COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
ARG APP_VERSION=dev
# libgo_envy_slim: the image reads only the real environment, never a .env file.
RUN CGO_ENABLED=0 go build -tags libgo_envy_slim -trimpath -buildvcs=false -ldflags="-s -w -X main.AppVersion=${APP_VERSION}" -o /app .

# --- Runtime: no shell, no package manager, only the static binary ---
FROM cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80

COPY --from=builder /app /app

# Numeric so Kubernetes runAsNonRoot can verify it.
USER 65532:65532

ENV APP_ENV=production APP_PORT=8080

EXPOSE 8080

# No shell or curl here, so the binary asks itself. Kubernetes ignores this: probe /livez and /readyz there.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["/app", "health"]

# DB_DSN and SHINKAI_MASTER_KEY are required and must come from the runtime (secret), never the image.
# Mount your JSON file and set SHINKAI_CONFIG to its path.
ENTRYPOINT ["/app"]
CMD ["serve"]
