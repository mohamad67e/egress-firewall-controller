# مرحله ۱: بیلد باینری کنترلر فایروال با Go
FROM golang:1.23-bookworm AS builder

WORKDIR /app
COPY go.mod go.sum* ./
RUN go mod download || true

COPY . .
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /usr/local/bin/egress-ctrl .

# مرحله ۲: ایمیج نهایی بر پایه Ubuntu 24.04 همراه با ابزارهای تست شبکه
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    iptables \
    iproute2 \
    curl \
    dnsutils \
    netcat-openbsd \
    iputils-ping \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /usr/local/bin/egress-ctrl /usr/local/bin/egress-ctrl

RUN mkdir -p /data

EXPOSE 9090

ENTRYPOINT ["/usr/local/bin/egress-ctrl"]