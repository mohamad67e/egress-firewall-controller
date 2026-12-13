# 🛡️ Egress Firewall Controller

**Container Egress Firewall & Telemetry Controller** — dynamic `iptables` rule management, real-time traffic monitoring via `NFLOG`, DNS mismatch detection, and a secure web panel backed by SQLite.

![Go](https://img.shields.io/badge/Go-1.23-00ADD8?style=flat-square&logo=go)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker)
![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?style=flat-square&logo=sqlite)

---

## Features

| Feature | Description |
|---|---|
| 🔥 **Dynamic Firewall** | Dedicated `EGRESS_CTRL` chain on `OUTPUT` and `FORWARD` |
| 📡 **NFLOG Telemetry** | Direct kernel packet capture (no dmesg dependency) |
| 🔍 **DNS Mismatch Detection** | Detects IP changes for whitelisted domains |
| 🌐 **Modern Web Panel** | Persian RTL dashboard with toasts, sidebar, stats |
| 🔐 **Multi-Layer Security** | Session + CSRF + Bearer Token + Anti Brute-Force |
| 💾 **SQLite Storage** | Pure-Go WAL database (no CGo) |
| 📦 **Batch Rules** | Bulk rule creation via textarea or API |
| 🔄 **Auto DNS Sync** | Periodic domain IP refresh (every 10 min) |
| 🚫 **Anti Brute-Force** | IP ban after 4 failed login attempts |
| 🔒 **IPv6 Blocking** | ip6tables enforcement in Strict mode |

---

## Quick Start

```bash
docker compose up -d --build
# Panel: http://127.0.0.1:9090  (admin / changeme)
```

---

## Project Structure

```
├── main.go                         Entry point
├── internal/
│   ├── store/store.go              SQLite storage (WAL)
│   ├── security/security.go        Session, CSRF, Rate-Limiter, Brute-Force
│   ├── firewall/manager.go         iptables engine + NFLOG
│   ├── telemetry/sniffer.go        NFLOG packet listener
│   └── api/
│       ├── server.go               REST API + middleware
│       └── login.go                Login page
├── web/index.html                  Dashboard (embedded)
├── docs/
│   ├── DOCKER_GUIDE.md             Docker deployment guide
│   └── API_GUIDE.md                API & panel user guide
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

## Configuration

| Env Variable | Default | Description |
|---|---|---|
| `FW_DATA_PATH` | `/data/egress.db` | SQLite database path |
| `FW_ADMIN_USER` | `admin` | Admin username |
| `FW_ADMIN_PASS` | `changeme` | Admin password |
| `FW_ADMIN_PASS_FILE` | — | Docker Secret for password |
| `FW_ALLOWED_IPS` | `127.0.0.1/32,172.16.0.0/12` | Allowed IPs |
| `FW_TRUSTED_PROXIES` | — | Trusted proxy IPs |
| `FW_LISTEN_ADDR` | `:9090` | Listen address |

---

## Testing

```bash
docker compose -f docker-compose.test.yml up -d --build
./scripts/test_egress.sh        # 23 E2E scenarios
./scripts/unban.sh              # Clear banned IPs
```

---

## Documentation

- [Docker Guide](docs/DOCKER_GUIDE.md) — Setup, build, troubleshooting
- [API & Panel Guide](docs/API_GUIDE.md) — Endpoints, curl examples, UI walkthrough

---

## API Quick Reference

```bash
# Status
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/status

# Batch add rules
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  http://127.0.0.1:9090/api/v1/rules/batch \
  -d '{"targets":"api.example.com\n8.8.8.8","ports":"80,443"}'
```

---

## License

MIT
