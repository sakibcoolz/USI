# syntax=docker/dockerfile:1

# Build stage: pinned Go toolchain, static binary.
FROM golang:1.27.4-alpine3.24 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/usi-api ./cmd/api

# Runtime stage: minimal, non-root, no shell.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/usi-api /usi-api
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usi-api"]
