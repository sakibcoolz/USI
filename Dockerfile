# syntax=docker/dockerfile:1

# Build stage: pinned Go toolchain, static binary.
FROM golang:1.27.4-alpine3.24 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY api ./api
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
COPY seeds ./seeds
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/api ./cmd/migrate
RUN mv /out/api /out/usi-api && mv /out/migrate /out/usi-migrate

# Runtime stage: minimal, non-root, no shell.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/usi-api /usi-api
COPY --from=build /out/usi-migrate /usi-migrate
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usi-api"]
