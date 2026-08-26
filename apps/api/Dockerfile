# Stage 1: Build binary
FROM golang:1.23-alpine AS builder

WORKDIR /app
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /bin/shipguard-api ./apps/api/cmd/server

# Stage 2: Minimal non-root runtime
FROM alpine:3.20

RUN addgroup -S shipguard && adduser -S shipguard -G shipguard
RUN apk --no-cache add ca-certificates curl

WORKDIR /app
COPY --from=builder /bin/shipguard-api /app/shipguard-api
COPY --from=builder /app/migrations /app/migrations

USER shipguard:shipguard
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8080/healthz || exit 1

ENTRYPOINT ["/app/shipguard-api"]
