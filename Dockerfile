# syntax=docker/dockerfile:1

# Stage 1: Build a static, stripped Linux binary with zero CGO dependencies and CA certificates.
FROM golang:1.26-alpine AS builder
RUN apk add --no-cache ca-certificates && mkdir -m 1777 /empty-tmp
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/piism ./cmd/piism

# Stage 2: Minimal distroless scratch image with root CA bundle for TLS cloud/Postgres targets.
FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /empty-tmp /tmp
COPY --from=builder /out/piism /piism
ENTRYPOINT ["/piism"]
