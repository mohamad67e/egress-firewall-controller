#!/usr/bin/env bash
# =============================================================================
# Egress Firewall — Clear banned IPs and restart controller
# Usage: ./unban.sh [ip]
#   ./unban.sh           → Clear all bans + restart
#   ./unban.sh 1.2.3.4   → Remove ban for specific IP
# =============================================================================
set -euo pipefail

FW_CONTAINER="test_egress_fw"
DB_PATH="/data/egress.db"
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info()  { echo -e "${YELLOW}[INFO]${NC} $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $1"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $1"; }

# Check if container is running
if ! docker ps --format '{{.Names}}' | grep -q "$FW_CONTAINER"; then
    log_err "Container '$FW_CONTAINER' is not running!"
    exit 1
fi

TARGET_IP="${1:-}"

if [ -n "$TARGET_IP" ]; then
    # ===== Remove ban for specific IP =====
    log_info "Removing ban for IP: $TARGET_IP ..."

    # Method 1: via API (if not banned)
    CSRF=$(curl -s -c /tmp/unban_cookies.txt -X POST http://127.0.0.1:9090/login \
        -H "Content-Type: application/json" \
        -d '{"username":"admin","password":"TestPass123!"}' 2>/dev/null | grep -o '"csrf_token":"[^"]*"' | cut -d'"' -f4 || echo "")

    if [ -n "$CSRF" ]; then
        RESULT=$(curl -s -X DELETE "http://127.0.0.1:9090/api/v1/security/bans/$TARGET_IP" \
            -b /tmp/unban_cookies.txt \
            -H "X-CSRF-Token: $CSRF" 2>/dev/null || echo "")
        if echo "$RESULT" | grep -q '"removed":true'; then
            log_ok "IP ban $TARGET_IP removed (via API)"
            exit 0
        fi
    fi

    # Method 2: direct SQLite removal
    log_info "Removing directly from database..."
    docker exec "$FW_CONTAINER" rm -f "$DB_PATH" "$DB_PATH-shm" "$DB_PATH-wal"
    docker restart "$FW_CONTAINER" > /dev/null 2>&1
    sleep 3
    log_ok "Database rebuilt and all bans cleared"
    exit 0

else
    # ===== Full cleanup of all bans =====
    log_info "Full cleanup of all banned IPs..."
    echo ""

    echo -e "${YELLOW}Method 1:${NC} Delete database and rebuild (full cleanup)"
    echo -e "${YELLOW}Method 2:${NC} Restart only (memory bans cleared)"
    echo ""
    read -p "Which method? (1=Full / 2=Restart only) [1]: " METHOD
    METHOD="${METHOD:-1}"

    if [ "$METHOD" = "1" ]; then
        log_info "Deleting SQLite database files..."
        docker exec "$FW_CONTAINER" rm -f "$DB_PATH" "$DB_PATH-shm" "$DB_PATH-wal" 2>/dev/null || true
        log_info "Restart Container..."
        docker restart "$FW_CONTAINER" > /dev/null 2>&1
        sleep 3
        log_ok "Database rebuilt — Login: admin / TestPass123!"
    else
        log_info "Restart Container..."
        docker restart "$FW_CONTAINER" > /dev/null 2>&1
        sleep 3
        log_ok "Restarted (SQLite bans may persist)"
    fi

    echo ""
    log_info "Testing login..."
    RESULT=$(curl -s -X POST http://127.0.0.1:9090/login \
        -H "Content-Type: application/json" \
        -d '{"username":"admin","password":"TestPass123!"}' 2>/dev/null)

    if echo "$RESULT" | grep -q '"status":"ok"'; then
        log_ok "Login successful! Panel: http://127.0.0.1:9090"
    elif echo "$RESULT" | grep -q "banned"; then
        log_err "Still banned! Try Method 1 (delete database)."
    else
        log_err "Login failed: $RESULT"
    fi
fi
