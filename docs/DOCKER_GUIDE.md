# Docker Deployment Guide — Egress Firewall Controller

## Table of Contents
1. [Prerequisites](#1-prerequisites)
2. [Building the Image](#2-building-the-image)
3. [Docker Compose Setup](#3-docker-compose-setup)
4. [Test Environment](#4-test-environment)
5. [Project Structure](#5-project-structure)
6. [Troubleshooting](#6-troubleshooting)

---

## 1. Prerequisites

| Tool | Version |
|---|---|
| Docker | 24.0+ |
| Docker Compose | v2.0+ |
| Go (for build only) | 1.23+ |

---

## 2. Building the Image

### Option 1: Build with Main Dockerfile (Multi-stage)

```bash
docker build -t egress-controller:latest .
```

This Dockerfile has two stages:
1. **Builder stage:** Compiles the Go binary (no CGo)
2. **Runtime stage:** Alpine image with iptables and the final binary

### Option 2: Manual Binary Build + Simple Dockerfile

If Go is installed on your system:

```bash
# Cross-compile for Linux
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o egress-ctrl-linux .

# Build the image
docker build -f Dockerfile.test -t egress-controller:latest .
```

> **Note:** `Dockerfile.test` uses a pre-built binary (no Go builder image needed).

### Option 3: Build with Docker Compose

```bash
docker compose build
```

---

## 3. Docker Compose Setup

### `docker-compose.yml` (Production)

```yaml
version: "3.8"

services:
  egress_fw:
    build: .
    container_name: egress_fw
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    environment:
      FW_DATA_PATH: /data/egress.db
      FW_ADMIN_USER: admin
      FW_ADMIN_PASS: "YourStrongPassword123!"
      FW_ADMIN_PASS_FILE: /run/secrets/fw_admin_pass
      FW_ALLOWED_IPS: "127.0.0.1/32,172.16.0.0/12,10.0.0.0/8"
    ports:
      - "9090:9090"
    volumes:
      - egress_data:/data
    networks:
      - egress_net
    read_only: true
    tmpfs:
      - /tmp

  test_ubuntu_client:
    build:
      context: .
      dockerfile: Dockerfile.client
    container_name: test_ubuntu_client
    network_mode: "service:egress_fw"
    depends_on:
      - egress_fw
    restart: unless-stopped

networks:
  egress_net:
    driver: bridge

volumes:
  egress_data:
```

### Getting Started

```bash
docker compose up -d --build
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `FW_DATA_PATH` | `/data/egress.db` | SQLite database path |
| `FW_ADMIN_USER` | `admin` | Admin username |
| `FW_ADMIN_PASS` | `changeme` | Admin password |
| `FW_ADMIN_PASS_FILE` | — | Docker Secret path for password |
| `FW_ALLOWED_IPS` | `127.0.0.1/32,172.16.0.0/12` | Allowed IPs for panel/API |
| `FW_TRUSTED_PROXIES` | — | Trusted proxy IPs (for X-Real-IP) |
| `FW_LISTEN_ADDR` | `:9090` | Listen address |

### Docker Secrets (More Secure)

```bash
echo "YourStrongPassword123!" > ./secrets/fw_admin_pass.txt
```

```yaml
services:
  egress_fw:
    environment:
      FW_ADMIN_PASS_FILE: /run/secrets/fw_admin_pass
    secrets:
      - fw_admin_pass

secrets:
  fw_admin_pass:
    file: ./secrets/fw_admin_pass.txt
```

---

## 4. Test Environment

### Run

```bash
docker compose -f docker-compose.test.yml up -d --build
```

### Test Environment Containers

| Container | Role                                     |
|---|------------------------------------------|
| `test_egress_fw` | Firewall controller (port 9090)          |
| `test_ubuntu_client` | Sample Ubuntu (shared network namespace) |

### Access Credentials

| Item | Value |
|---|---|
| Panel URL | `http://127.0.0.1:9090` |
| Username | `admin` |
| Password | `TestPass123!` |

### Running Automated Tests

```bash
chmod +x scripts/test_egress.sh
./scripts/test_egress.sh
```

### Cleaning Up Test Environment

```bash
docker compose -f docker-compose.test.yml down -v
```

### Fixing DNS Issues in Test Environment

If DNS is not working (`Could not resolve host`):

```bash
# Check shared network namespace
docker exec test_ubuntu_client ip link show | grep eth

# If eth0 is missing, recreate the environment:
docker compose -f docker-compose.test.yml down
docker compose -f docker-compose.test.yml up -d --build
```

> **Important:** Just `restart` is not enough. Always run `down` then `up`.

---

## 5. Project Structure

```
egress-firewall-controller/
├── main.go                         Entry point
├── internal/
│   ├── store/store.go              SQLite storage (WAL)
│   ├── security/security.go        Session, CSRF, Rate-Limiter, Brute-Force
│   ├── firewall/manager.go         iptables engine + NFLOG
│   ├── telemetry/sniffer.go        NFLOG packet listener
│   └── api/
│       ├── server.go               REST API + middleware
│       └── login.go                Login page
├── web/index.html                  Web dashboard (embedded)
├── docs/
│   ├── DOCKER_GUIDE.md             This file
│   └── API_GUIDE.md                API & panel guide
├── scripts/
│   ├── test_egress.sh              E2E test suite
│   └── unban.sh                    Unban helper
├── Dockerfile                      Multi-stage build
├── Dockerfile.test                 Pre-built binary image
├── Dockerfile.client               Test client image
├── docker-compose.yml              Production
└── docker-compose.test.yml         Test environment
```

---

## 6. Troubleshooting

### Issue: `dmesg` does not work in container
**Solution:** NFLOG is used instead (no `dmesg` needed). Only `NET_ADMIN` is required.

### Issue: `fatal error: deadlock` in SQLite
**Solution:** Delete database files and restart:
```bash
docker exec egress_fw rm -f /data/egress.db*
docker restart egress_fw
```

### Issue: Login fails (IP banned)
**Solution:** Run the `unban.sh` script:
```bash
./scripts/unban.sh
```

### Issue: IPv6 traffic bypasses the firewall
**Solution:** `ip6tables` automatically blocks IPv6 traffic in Strict mode.

### Issue: test_ubuntu_client container cannot access the internet
**Check:**
```bash
# Is the network namespace shared?
docker exec test_ubuntu_client ip link show | grep eth

# Are iptables rules applied?
docker exec egress_fw iptables -L EGRESS_CTRL -n -v

# Is DNS working?
docker exec test_ubuntu_client nslookup google.com
```
