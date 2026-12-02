# syntax=docker/dockerfile:1

# Build context must be the repository root:
#   docker build -f build/docker/Dockerfile .

FROM golang:1.27 AS builder
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.Version=${VERSION}" -o /out/pig ./cmd/pig

ARG DOCKER_BASE_IMAGE=debian:stable-slim
FROM ${DOCKER_BASE_IMAGE}
RUN if command -v apt-get >/dev/null 2>&1; then \
        apt-get update \
        && apt-get install -y --no-install-recommends ca-certificates nftables \
        && rm -rf /var/lib/apt/lists/*; \
    else \
        apk add --no-cache ca-certificates nftables; \
    fi

COPY build/docker/start.sh /start.sh
RUN chmod +x /start.sh

COPY --from=builder /out/pig /pig

ENTRYPOINT ["/start.sh"]
