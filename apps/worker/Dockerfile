# Stage 1: Build binary
FROM golang:1.23-alpine AS builder

WORKDIR /app
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /bin/shipguard-worker ./apps/worker/cmd/worker

# Stage 2: Minimal non-root worker runtime
FROM alpine:3.20

RUN addgroup -S shipguard && adduser -S shipguard -G shipguard
RUN apk --no-cache add ca-certificates git curl

WORKDIR /app
COPY --from=builder /bin/shipguard-worker /app/shipguard-worker

USER shipguard:shipguard
EXPOSE 9091

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:9091/healthz || exit 1

ENTRYPOINT ["/app/shipguard-worker"]
