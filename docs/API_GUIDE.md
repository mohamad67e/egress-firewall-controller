# API & User Panel Guide — Egress Firewall Controller

## Table of Contents
1. [Panel Login](#1-panel-login)
2. [Dashboard](#2-dashboard)
3. [Rules Management](#3-rules-management)
4. [Batch Add](#4-batch-add)
5. [Telemetry](#5-telemetry)
6. [Connection Test](#6-connection-test)
7. [Security](#7-security)
8. [REST API](#8-rest-api)
9. [curl Examples](#9-curl-examples)

---

## 1. Panel Login

URL: `http://<SERVER-IP>:9090`

| Field | Default Value |
|---|---|
| Username | `admin` |
| Password | `TestPass123!` (test environment) |

**Security Notes:**
- After **4 failed attempts**, your IP is banned for **30 minutes**
- Session expires after **2 hours**
- Change password from the **Settings** tab

---

## 2. Dashboard

On the main page, 4 statistics cards are displayed:

| Card | Description |
|---|---|
| **Active Rules** | Number of active rules |
| **Dropped Packets** | DROP count in telemetry |
| **Banned IPs** | IPs banned by Anti Brute-Force |
| **System Status** | Current mode (Strict / Bypass / Disabled) |

### Quick Controls
- **Enable Rules (Strict)** — Strict mode (whitelist only)
- **Temporary Bypass** — Bypass mode with 15-minute timer
- **Disable** — Free pass all traffic
- **Sync DNS** — Refresh domain IPs

---

## 3. Rules Management

### Add Single Rule
1. Go to the **Whitelist Rules** tab
2. Fill in the fields:
   - **Name:** Descriptive name (e.g. "Payment Gateway")
   - **Destination:** domain (`api.sms.ir`), IP (`1.2.3.4`) or CIDR (`185.143.232.0/24`)
   - **Protocol:** TCP / UDP / ICMP / ALL
   - **Port:** `443` or `80,443` or `8000:8010`
3. Click the **Add** button

### Edit Rule
- Click the pencil icon next to any rule → Edit modal opens
- Modify fields and click **Save Changes**

### Enable/Disable
- **Toggle** next to each rule: Green = active, Gray = inactive

### Delete Rule
- Click the trash icon next to any rule

### Export / Import
- **Export:** Download all rules as JSON file
- **Import:** Restore rules from JSON file

---

## 4. Batch Add

In the **Whitelist Rules** tab, find the **Batch Add Rules** section.

### Usage
1. In the textarea, enter one domain or IP per line:
```
api.sms.ir
parspack.com
8.8.8.8
# This comment line is ignored
185.143.232.0/24
```
2. Select **Protocol** (TCP / UDP / ICMP / ALL)
3. Enter **Ports**: `443` or `80,443` or `8000:8010`
4. Click the **Batch Add** button

**Result:** For each line, a rule with the specified ports is created and enabled.

---

## 5. Telemetry

The **Telemetry** tab displays recorded network packets.

| Column | Description |
|---|---|
| **Time** | Packet timestamp |
| **Status** | `DROP` (blocked) / `BYPASS` (pass) / `DNS` (query) |
| **Source** | Source IP and container name |
| **Destination** | Destination IP and port |
| **Domain / Mismatch** | Associated domain or DNS mismatch alert |
| **Action** | "Allow" and "Update DNS" buttons |

### Buttons
- **Refresh** — Reload logs
- **Clear** — Delete all logs
- **Auto** — Toggle auto-refresh (every 5 seconds)

### DNS Mismatch Alert
When a whitelisted domain changes its IP, a red alert is shown:
- **Update DNS:** Updates the domain rule with the new IP

---

## 6. Connection Test

Real connectivity test from inside the server:

| Field | Description |
|---|---|
| Destination | Domain or IP |
| Protocol | TCP / UDP |
| Port | Destination port (default: 443) |

Result includes: connection status (success/failure), connected IP, response time.

---

## 7. Security

### Banned IPs
- View IPs banned by Anti Brute-Force
- **Unban:** Button next to each IP

### API Tokens
- Create tokens with `readonly` or `admin` scope
- Token is displayed **only once** — Save it
- Usage: `Authorization: Bearer <TOKEN>`

### Audit Log
- Security events: login, logout, rule changes, IP bans

### Change Password
In the **Settings** tab:
- Username
- Current password
- New password (minimum 8 characters)

---

## 8. REST API

### Authentication

Three methods:

```bash
# 1. Bearer Token (recommended)
curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:9090/api/v1/status

# 2. Session Cookie (via web login)
curl -b cookies.txt http://127.0.0.1:9090/api/v1/status

# 3. Session + CSRF (for POST/DELETE/PUT)
curl -b cookies.txt -H "X-CSRF-Token: <CSRF>" -X POST ...
```

### Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/probe` | Health check (no auth) |
| `GET` | `/api/v1/status` | System status |
| `POST` | `/api/v1/mode` | Change mode (strict/bypass/disabled) |
| `GET` | `/api/v1/rules` | Rules list |
| `POST` | `/api/v1/rules` | Add rule |
| `POST` | `/api/v1/rules/batch` | Batch add rules |
| `PUT` | `/api/v1/rules` | Edit rule |
| `POST` | `/api/v1/rules/toggle?id=` | Toggle rule |
| `DELETE` | `/api/v1/rules?id=` | Delete rule |
| `POST` | `/api/v1/rules/sync-dns` | Sync DNS |
| `GET` | `/api/v1/logs` | Telemetry logs |
| `DELETE` | `/api/v1/logs` | Clear logs |
| `POST` | `/api/v1/test` | Test connection |
| `GET` | `/api/v1/export` | Export rules (JSON) |
| `POST` | `/api/v1/import` | Import rules |
| `GET` | `/api/v1/security/bans` | Banned IPs list |
| `DELETE` | `/api/v1/security/bans/{ip}` | Unban |
| `GET` | `/api/v1/security/tokens` | Tokens list |
| `POST` | `/api/v1/security/tokens` | Create token |
| `DELETE` | `/api/v1/security/tokens/{id}` | Delete token |
| `POST` | `/api/v1/security/password` | Change password |
| `GET` | `/api/v1/security/audit` | Audit log |

---

## 9. curl Examples

### Get API Token
```bash
# Login and get CSRF
curl -s -c cookies.txt -X POST http://127.0.0.1:9090/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"TestPass123!"}'

# Create token
CSRF=$(grep csrf_token cookies.txt | awk '{print $NF}')
curl -s -b cookies.txt -H "X-CSRF-Token: $CSRF" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/security/tokens \
  -d '{"name":"MyScript","scope":"admin"}'
```

### Add Single Rule
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/rules \
  -d '{"name":"SMS Gateway","target":"api.sms.ir","protocol":"tcp","port":"443"}'
```

### Batch Add Rules
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/rules/batch \
  -d '{
    "targets": "api.sms.ir\nparspack.com\n8.8.8.8",
    "protocol": "tcp",
    "ports": "80,443"
  }'
```

### Change Mode to Bypass
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/mode \
  -d '{"mode":"bypass","ttl_minutes":15}'
```

### View Logs
```bash
# All logs
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/logs

# Only DROP
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:9090/api/v1/logs?action=DROP"
```

### Test Connection
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/test \
  -d '{"target":"api.sms.ir","port":"443","protocol":"tcp"}'
```

### Edit Rule
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X PUT http://127.0.0.1:9090/api/v1/rules \
  -d '{"id":"RULE_ID","name":"Updated","target":"api.sms.ir","protocol":"tcp","port":"443,587","enabled":true}'
```

### Unban IP
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -X DELETE http://127.0.0.1:9090/api/v1/security/bans/192.168.1.100
```

---

## Important Notes

- **CSRF:** All POST/DELETE/PUT requests with session cookie need `X-CSRF-Token` header
- **Rate Limit:** Maximum 60 requests per minute for API
- **Brute-Force:** 4 failed attempts → 30-minute ban
- **Bearer Token:** GET requests do not need CSRF
