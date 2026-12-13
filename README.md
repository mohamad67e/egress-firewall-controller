# 🛡️ Egress Firewall Controller

**Container Egress Firewall & Telemetry Controller** — dynamic `iptables` rule management, real-time traffic monitoring via `NFLOG`, DNS mismatch detection, and a secure web panel backed by SQLite.

![Go](https://img.shields.io/badge/Go-1.23-00ADD8?style=flat-square&logo=go)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker)
![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?style=flat-square&logo=sqlite)

---

## ✨ Features

| Feature                       | Description                                             |
|-------------------------------|---------------------------------------------------------|
| 🔥 **Dynamic Firewall**       | Dedicated `EGRESS_CTRL` chain on `OUTPUT` and `FORWARD` |
| 📡 **NFLOG Telemetry**        | Direct kernel packet capture (no dmesg dependency)      |
| 🔍 **DNS Mismatch Detection** | Detects IP changes for whitelisted domains              |
| 🌐 **Modern Web Panel**       | Persian RTL dashboard with toasts, sidebar, stats       |
| 🔐 **Multi-Layer Security**   | Session + CSRF + Bearer Token + Anti Brute-Force        |
| 💾 **SQLite Storage**         | Pure-Go WAL database (no CGo)                           |
| 📦 **Batch Rules**            | Bulk rule creation via textarea or API                  |
| 🔄 **Auto DNS Sync**          | Periodic domain IP refresh (every 10 min)               |
| 🚫 **Anti Brute-Force**       | IP ban after 4 failed login attempts                    |
| 🔒 **IPv6 Blocking**          | ip6tables enforcement in Strict mode                    |

---

## 🏗️ Architecture

### System Overview

```
┌────────────────────────────────────────────────────────────────┐
│                        🖥️ Docker Host                          │
│                                                                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │              🔥 Egress Firewall Container                │  │
│  │                                                          │  │
│  │   ┌─────────────┐    ┌──────────────┐    ┌────────────┐  │  │
│  │   │ Go App      │───▶│ iptables     │───▶│ 🌐Internet │  │  │
│  │   │ (Controller)│    │ EGRESS_CTRL  │    └────────────┘  │  │
│  │   └──────┬──────┘    └──────┬───────┘                    │  │
│  │          │                  │                            │  │
│  │   ┌──────▼──────┐    ┌──────▼───────┐                    │  │
│  │   │ SQLite      │    │ NFLOG Socket │                    │  │
│  │   │ egress.db   │    │ Groups 100/  │                    │  │
│  │   └─────────────┘    │ 101          │                    │  │
│  │                      └──────────────┘                    │  │
│  │   ┌─────────────┐                                        │  │
│  │   │ Web Panel   │◀──── 👤 Admin (http://:9090)           │  │
│  │   │ :9090       │                                        │  │
│  │   └─────────────┘                                        │  │
│  └──────────────────────────────────────────────────────────┘  │
│          ▲                                                     │
│          │ network_mode: "service:egress_fw"                   │
│          │ (shared network namespace)                          │
│  ┌───────┴───────────────────────────────────────────────┐     │
│  │           📦 Application Containers                   │     │
│  │  ┌────────────┐  ┌────────────┐  ┌─────────────────┐  │     │
│  │  │ Odoo Web   │  │ Odoo Cron  │  │ Other Services  │  │     │
│  │  └────────────┘  └────────────┘  └─────────────────┘  │     │
│  └───────────────────────────────────────────────────────┘     │
└────────────────────────────────────────────────────────────────┘
```

### Packet Flow

```
    📤 Outgoing Packet
           │
           ▼
   ┌───────────────┐
   │  EGRESS_CTRL  │
   │    Chain      │
   └───────┬───────┘
           │
     ┌─────┴─────────────────────────────────────────┐
     │              Rule Matching                    │
     │                                               │
     │  ┌──────────────┐     ┌──────────────────┐    │
     │  │ lo (loopback)│────▶│ ✅ ACCEPT        │    │
     │  └──────────────┘     └──────────────────┘    │
     │  ┌──────────────┐     ┌──────────────────┐    │
     │  │ Established/ │────▶│ ✅ ACCEPT        │    │
     │  │ Related      │     └──────────────────┘    │
     │  └──────────────┘                             │
     │  ┌──────────────┐     ┌──────────────────┐    │
     │  │ Private IPs  │────▶│ ✅ ACCEPT        │    │
     │  │ 10/8,172.16/12│    └──────────────────┘    │
     │  └──────────────┘                             │
     │  ┌──────────────┐     ┌──────────┐            │
     │  │ DNS Port 53  │──=─▶│ 📝 NFLOG │──▶ ✅ ACCEPT│
     │  └──────────────┘     │ Group 101│            │
     │                       └──────────┘            │
     │  ┌──────────────┐     ┌──────────────────┐    │
     │  │ Whitelisted  │────▶│ ✅ ACCEPT        │    │
     │  │ Rule Match   │     └──────────────────┘    │
     │  └──────────────┘                              │
     │                                                │
     │  ──── No Match ────▶ Strict Mode               │
     │                       ┌──────────┐   ┌───────┐ │
     │                       │ 📝 NFLOG │──▶│ ❌DROP │ │
     │                       │ Group 100│   └───────┘ │
     │                       └──────────┘             │
     │                                                │
     │  ──── No Match ────▶ Bypass Mode               │
     │                       ┌──────────┐             │
     │                       │ 📝 NFLOG │──▶ ✅ ACCEPT│
     │                       │ Group 101│             │
     │                       └──────────┘             │
     └────────────────────────────────────────────────┘
```

### NFLOG Telemetry Pipeline

```
┌─────────────────┐
│  Linux Kernel   │
│  Netfilter      │
└────────┬────────┘
         │  NFLOG (Netlink Socket)
    ┌────┴─────────────────────┐
    │                          │
    ▼                          ▼
┌────────────┐          ┌────────────┐
│ Listener   │          │ Listener   │
│ Group 100  │          │ Group 101  │
│ (DROP)     │          │ (BYPASS/   │
│            │          │  DNS)      │
└─────┬──────┘          └─────┬──────┘
      │                       │
      └───────────┬───────────┘
                  ▼
        ┌─────────────────┐
        │ Packet Parser   │
        │ IPv4 Header     │
        │ (SRC, DST,      │
        │  PROTO, DPORT)  │
        └────────┬────────┘
                 ▼
        ┌─────────────────┐
        │ DNS Mismatch    │
        │ Detector        │
        └────────┬────────┘
                 ▼
        ┌─────────────────┐
        │ Ring Buffer     │
        │ 2000 entries    │
        └────────┬────────┘
                 ▼
        ┌─────────────────┐
        │ REST API        │
        │ /api/v1/logs    │
        └────────┬────────┘
                 ▼
        ┌─────────────────┐
        │ Web Panel       │
        │ Telemetry Tab   │
        └─────────────────┘
```

### Security Layers

```
   🌐 Incoming Request
           │
           ▼
   ┌───────────────────┐     Not Allowed     ┌─────────────────┐
   │ IP Whitelist      │────────────────────▶│ ❌ 403 Forbidden│
   │ FW_ALLOWED_IPS    │                     └─────────────────┘
   └─────────┬─────────┘
             │ Allowed
             ▼
   ┌───────────────────┐     Yes             ┌─────────────────┐
   │ IP Banned?        │────────────────────▶│ 🚫 429 Banned   │
   │ (Brute-Force)     │                     └─────────────────┘
   └─────────┬─────────┘
             │ No
             ▼
   ┌───────────────────┐     Exceeded        ┌─────────────────┐
   │ Rate Limiter      │────────────────────▶│ 🚫 429 Too Many │
   │ 60 req/min        │                     └─────────────────┘
   └─────────┬─────────┘
             │ OK
             ▼
   ┌───────────────────┐
   │ Authentication    │
   │                   │
   │  • Bearer Token   │──▶ SHA-256 Validation
   │  • Session Cookie │──▶ Session Validation
   │  • None           │──▶ ❌ 401 Unauthorized
   └─────────┬─────────┘
             │ Valid
             ▼
   ┌───────────────────┐     Invalid         ┌─────────────────┐
   │ CSRF Check        │────────────────────▶│ ❌ 403 CSRF     │
   │ (POST/PUT/DELETE) │                     └─────────────────┘
   └─────────┬─────────┘
             │ Valid
             ▼
   ┌───────────────────┐
   │ ✅ Request Handler │
   └───────────────────┘
```

---

## 📦 docker-compose.test.yml Explained

The test environment simulates the production setup with two containers sharing a network namespace:

```yaml
version: "3.8"

services:
  # ─── The Egress Firewall Controller ───
  test_egress_fw:
    build:
      context: .
      dockerfile: Dockerfile.test       # Uses pre-built binary (faster build)
    container_name: test_egress_fw
    restart: unless-stopped
    cap_add:
      - NET_ADMIN                        # Required for iptables management
    environment:
      FW_DATA_PATH: /data/egress.db      # SQLite database location
      FW_ADMIN_USER: admin               # Panel login username
      FW_ADMIN_PASS: "TestPass123!"      # Panel login password
      FW_ALLOWED_IPS: "127.0.0.1/32,172.16.0.0/12,10.0.0.0/8"
    ports:
      - "9090:9090"                      # Web panel + API
    volumes:
      - test_fw_data:/data               # Persistent database
    networks:
      - test_net
    read_only: true                      # Hardened filesystem
    tmpfs:
      - /tmp

  # ─── Simulated Application Container (like Odoo) ───
  test_ubuntu_client:
    build:
      context: .
      dockerfile: Dockerfile.client      # Ubuntu + curl + ca-certificates
    container_name: test_ubuntu_client
    network_mode: "service:test_egress_fw"  # ← KEY: shares network with firewall
    depends_on:
      - test_egress_fw
    restart: unless-stopped

networks:
  test_net:
    driver: bridge

volumes:
  test_fw_data:
```

### How It Works

```
┌──────────────────────────────────────────────────┐
│              test_net (Bridge Network)           │
│                                                  │
│  ┌───────────────────────────────────────────┐   │
│  │  🔥 test_egress_fw                        │   │
│  │  eth0: 172.x.x.2                          │   │
│  │  ┌──────────────┐  ┌───────────────────┐  │   │
│  │  │ Go App       │  │ iptables          │  │   │
│  │  │ (Controller) │─▶│ EGRESS_CTRL       │──┼───┼──▶ 🌐 Internet
│  │  └──────────────┘  └───────────────────┘  │   │
│  │  ┌──────────────┐  ┌───────────────────┐  │   │
│  │  │ SQLite       │  │ NFLOG             │  │   │
│  │  │ egress.db    │  │ Groups 100/101    │  │   │
│  │  └──────────────┘  └───────────────────┘  │   │
│  │  ┌──────────────┐                         │   │
│  │  │ Web Panel    │◀─── 👤 Browser :9090    │   │
│  │  └──────────────┘                         │   │
│  └───────────────────────────────────────────┘   │
│                    ▲                             │
│                    │ network_mode:               │
│                    │ "service:test_egress_fw"    │
│                    │ (shared network namespace)  │
│  ┌─────────────────┴────────────────────────┐    │
│  │  📦 test_ubuntu_client                   │    │
│  │  (simulates Odoo)                        │    │
│  │  All outbound traffic goes through FW    │    │
│  └──────────────────────────────────────────┘    │
└──────────────────────────────────────────────────┘
```

**Key Points:**
1. **`network_mode: "service:test_egress_fw"`** — The client container shares the same network namespace as the firewall. ALL its outbound traffic passes through the firewall's iptables rules.
2. **`cap_add: [NET_ADMIN]`** — Required for the Go application to manage iptables rules.
3. **`read_only: true`** — The container filesystem is read-only (only `/data` volume is writable).
4. **SQLite in Volume** — Database persists across container restarts.

> ⚠️ **Important:** When modifying `network_mode`, always run `docker compose down` then `up` (not just `restart`). The shared network namespace is only established during container creation.

---

## 🖥️ Web Panel Features

### Dashboard (Home)
- **Statistics cards** — Active rules count, dropped packets, banned IPs, system mode
- **Quick controls** — Switch between Strict / Bypass / Disabled modes
- **Recent events** — Last 5 telemetry entries at a glance
- **Auto-refresh** — Telemetry updates every 5 seconds

### Rules Management
| Feature | Description |
|---|---|
| **Add Rule** | Single rule: target (domain/IP/CIDR), protocol, port |
| **Edit Rule** | ✏️ button → modal with all fields + enable/disable toggle |
| **Toggle Rule** | Green switch = active, Gray = inactive (with text label) |
| **Delete Rule** | 🗑️ button with instant removal |
| **Batch Add** | Textarea (one target per line) + protocol + ports (comma-separated) |
| **Export** | Download all rules as JSON file |
| **Import** | Restore rules from JSON file |

**Batch Add Example:**
```
# Textarea input (one per line):
api.sms.ir
parspack.com
8.8.8.8
# This comment line is ignored
185.143.232.0/24

# Port field: 80,443
# Result: 5 rules created, each with ports 80 and 443, all enabled
```

### Telemetry
| Feature | Description |
|---|---|
| **Live Logs** | DROP / BYPASS / DNS packets with source, destination, protocol |
| **DNS Mismatch Alert** | Red badge when a whitelisted domain changed its IP |
| **Quick Allow** | "+ Allow" button — instantly whitelist a blocked IP |
| **Update DNS Rule** | "Update DNS" button — refresh domain's IP in existing rule |
| **Clear Logs** | 🗑️ Clear all telemetry entries |
| **Auto-refresh** | ⏸️/▶️ Toggle automatic refresh (every 5 seconds) |

### Connection Test
- Test TCP/UDP connectivity to any target
- Shows: success/failure, resolved IP, latency (ms)
- Runs from inside the firewall container's network

### Security
| Feature | Description |
|---|---|
| **Banned IPs** | View all IPs banned by Anti Brute-Force + unban button |
| **API Tokens** | Create tokens with `readonly` or `admin` scope |
| **Audit Log** | Login attempts, rule changes, mode switches, ban events |
| **Password Change** | Change admin password (old + new password) |

### Settings
- Change admin password
- System information (version, storage type, telemetry method, port)

### Authentication & Login
- **Login form** with animated background and attempt counter
- **4 failed attempts** → IP banned for 30 minutes
- **Visual progress bar** showing attempts (green → yellow → red)
- **Session** expires after 2 hours
- **CSRF protection** on all state-changing requests
- **Logout** button in sidebar

---

## 🐳 Production Docker Compose Setup

### Basic Setup

```yaml
version: "3.8"

services:
  egress_fw:
    build: .
    container_name: egress_fw
    restart: unless-stopped
    cap_add:
      - NET_ADMIN                        # Required for iptables
    environment:
      FW_DATA_PATH: /data/egress.db
      FW_ADMIN_USER: admin
      FW_ADMIN_PASS: "YourStrongPassword123!"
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

  # ─── Application containers with controlled outbound traffic ───
  odoo_web:
    image: odoo:17
    network_mode: "service:egress_fw"    # ← All traffic goes through firewall
    depends_on:
      - egress_fw
    volumes:
      - odoo_web_data:/var/lib/odoo

  odoo_cron:
    image: odoo:17
    network_mode: "service:egress_fw"    # ← Same firewall rules
    depends_on:
      - egress_fw

  # ─── Uncontrolled containers (normal network) ───
  nginx:
    image: nginx:alpine
    ports:
      - "80:80"
      - "443:443"
    networks:
      - egress_net                       # ← Normal network, not controlled

networks:
  egress_net:
    driver: bridge

volumes:
  egress_data:
  odoo_web_data:
```

### Network Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    egress_net (Bridge Network)                  │
│                                                                 │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │  🔥 egress_fw                                             │  │
│  │  eth0: 172.x.x.2    :9090                                 │  │
│  │  ┌──────────────┐  ┌───────────────────┐  ┌───────────┐   │  │
│  │  │ Go App       │  │ iptables          │  │ Web Panel │   │  │
│  │  │ (Controller) │─▶│ EGRESS_CTRL       │  │ :9090     │   │  │
│  │  └──────────────┘  └────────┬──────────┘  └───────────┘   │  │
│  └─────────────────────────────┼─────────────────────────────┘  │
│                                │                                │
│           ┌────────────────────┼──────────────────┐             │
│           │                    │                  │             │
│  ┌────────┴───────┐  ┌────────┴───────┐  ┌────────┴───────┐     │
│  │ Protected      │  │ Protected      │  │ Protected      │     │
│  │ (network_mode: │  │ (network_mode: │  │ (network_mode: │     │
│  │  service:      │  │  service:      │  │  service:      │     │
│  │  egress_fw)    │  │  egress_fw)    │  │  egress_fw)    │     │
│  │                │  │                │  │                │     │
│  │ ┌────────────┐ │  │ ┌────────────┐ │  │ ┌────────────┐ │     │
│  │ │ Odoo Web   │ │  │ │ Odoo Cron  │ │  │ │ Other Apps │ │     │
│  │ └────────────┘ │  │ └────────────┘ │  │ └────────────┘ │     │
│  └────────────────┘  └────────────────┘  └────────────────┘     │
│           │                    │                    │           │
│           └────────────────────┼────────────────────┘           │
│                                │                                │
│                        All outbound traffic                     │
│                        goes through firewall                    │
│                                │                                │
│                                ▼                                │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  Unprotected (normal network, NOT controlled)            │   │
│  │  ┌────────────┐  ┌────────────┐  ┌────────────┐          │   │
│  │  │ Nginx      │  │ PostgreSQL │  │ Redis      │          │   │
│  │  │ :80, :443  │  │ internal   │  │ internal   │          │   │
│  │  └────────────┘  └────────────┘  └────────────┘          │   │
│  └──────────────────────────────────────────────────────────┘   │
│                                │                                │
└────────────────────────────────┼────────────────────────────────┘
                                 │
                                 ▼
                          🌐 Internet
```

### Container Configuration Guide

| Container Type | Network Config | Outbound Traffic |
|---|---|---|
| **Firewall** (`egress_fw`) | `networks: [egress_net]` | Controlled (self) |
| **Protected** (Odoo, apps) | `network_mode: "service:egress_fw"` | ✅ Controlled by firewall |
| **Unprotected** (Nginx, DB) | `networks: [egress_net]` | ❌ Not controlled |
| **Internal only** (Redis, DB) | `networks: [egress_net]` + no `ports` | Blocked externally |

### Step-by-Step Setup

**1. Create the project:**
```bash
mkdir egress-firewall && cd egress-firewall
# Copy project files here
```

**2. Build the image:**
```bash
docker build -t egress-controller:latest .
# Or with docker-compose:
docker compose build
```

**3. Configure firewall rules (via panel or API):**
```bash
# Open panel
open http://127.0.0.1:9090

# Login: admin / YourStrongPassword123!

# Add rules for required services (batch):
# Textarea:
#   api.sms.ir
#   parspack.com
#   registry.odoo.com
# Ports: 443
```

**4. Start protected containers:**
```bash
docker compose up -d
```

**5. Verify:**
```bash
# Check iptables rules
docker exec egress_fw iptables -L EGRESS_CTRL -n -v

# Test from protected container
docker exec odoo_web curl -I https://api.sms.ir

# Check telemetry
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/logs
```

### Environment Variables

| Variable             | Default                      | Description                                   |
|----------------------|------------------------------|-----------------------------------------------|
| `FW_DATA_PATH`       | `/data/egress.db`            | SQLite database path                          |
| `FW_ADMIN_USER`      | `admin`                      | Admin username                                |
| `FW_ADMIN_PASS`      | `changeme`                   | Admin password                                |
| `FW_ADMIN_PASS_FILE` | —                            | Docker Secret path for password               |
| `FW_ALLOWED_IPS`     | `127.0.0.1/32,172.16.0.0/12` | IPs allowed to access panel/API               |
| `FW_TRUSTED_PROXIES` | —                            | Trusted proxy IPs (for X-Real-IP behind Nginx) |
| `FW_LISTEN_ADDR`     | `:9090`                      | Listen address                                |

### Docker Secrets (Recommended)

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

### Firewall Modes

| Mode                  | Behavior                                   | Use Case               |
|-----------------------|--------------------------------------------|------------------------|
| **Strict** (default)  | Only whitelisted rules pass, rest DROP     | Production             |
| **Bypass** (with TTL) | All traffic passes, NEW connections logged | Maintenance, Discovery |
| **Disabled**          | No firewall rules applied                  | Emergency              |

### iptables Rules (Auto-Generated)

```
EGRESS_CTRL Chain:
  1. ACCEPT  lo (loopback)
  2. ACCEPT  ctstate ESTABLISHED,RELATED
  3. ACCEPT  172.16.0.0/12 (Docker internal)
  4. ACCEPT  10.0.0.0/8 (Private)
  5. ACCEPT  192.168.0.0/16 (Private)
  6. NFLOG   udp dport 53 (DNS logging)
  7. ACCEPT  udp dport 53 (DNS)
  8. NFLOG   tcp dport 53 (DNS logging)
  9. ACCEPT  tcp dport 53 (DNS)
 10. ACCEPT  [whitelisted rules...]
 11. NFLOG   limit 120/min (DROP logging)
 12. DROP    (default deny)
```

---

## 📁 Project Structure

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
│   ├── test_egress.sh              E2E test suite (23 scenarios)
│   └── unban.sh                    Unban helper
├── Dockerfile                      Multi-stage build
├── Dockerfile.test                 Pre-built binary image
├── Dockerfile.client               Test client image
├── docker-compose.yml              Production
└── docker-compose.test.yml         Test environment
```

---

## 🧪 Testing

```bash
# Start test environment
docker compose -f docker-compose.test.yml up -d --build

# Run E2E tests (23 scenarios)
./scripts/test_egress.sh

# Clear banned IPs if locked out
./scripts/unban.sh
```

---

## 📚 Documentation

- [Docker Guide](docs/DOCKER_GUIDE.md) — Setup, build, troubleshooting
- [API & Panel Guide](docs/API_GUIDE.md) — Endpoints, curl examples, UI walkthrough

---

## 🔌 API Quick Reference

```bash
# Status
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/status

# Batch add rules
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  http://127.0.0.1:9090/api/v1/rules/batch \
  -d '{"targets":"api.example.com\n8.8.8.8","ports":"80,443"}'

# Get telemetry logs
curl -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:9090/api/v1/logs?action=DROP"
```

---

## License

MIT
