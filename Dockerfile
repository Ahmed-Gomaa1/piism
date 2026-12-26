# syntax=docker/dockerfile:1

# Stage 1: Build a static, stripped Linux binary with zero CGO dependencies.
FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/piism ./cmd/piism

# Stage 2: Minimal distroless scratch image (~4 MB, no shell, zero OS attack surface).
FROM scratch
COPY --from=builder /out/piism /piism
ENTRYPOINT ["/piism"]
