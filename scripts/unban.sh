#!/usr/bin/env bash
# =============================================================================
# Egress Firewall — پاکسازی IPهای بن شده و ری‌استارت کنترلر
# Usage: ./unban.sh [ip]
#   ./unban.sh           → پاکسازی تمام بن‌ها + ری‌استارت
#   ./unban.sh 1.2.3.4   → حذف بن یک IP خاص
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

# بررسی اجرا بودن کانتینر
if ! docker ps --format '{{.Names}}' | grep -q "$FW_CONTAINER"; then
    log_err "کانتینر '$FW_CONTAINER' در حال اجرا نیست!"
    exit 1
fi

TARGET_IP="${1:-}"

if [ -n "$TARGET_IP" ]; then
    # ===== حذف بن یک IP خاص =====
    log_info "در حال حذف بن IP: $TARGET_IP ..."

    # روش ۱: از طریق API (اگر بن نشده باشید)
    CSRF=$(curl -s -c /tmp/unban_cookies.txt -X POST http://127.0.0.1:9090/login \
        -H "Content-Type: application/json" \
        -d '{"username":"admin","password":"TestPass123!"}' 2>/dev/null | grep -o '"csrf_token":"[^"]*"' | cut -d'"' -f4 || echo "")

    if [ -n "$CSRF" ]; then
        RESULT=$(curl -s -X DELETE "http://127.0.0.1:9090/api/v1/security/bans/$TARGET_IP" \
            -b /tmp/unban_cookies.txt \
            -H "X-CSRF-Token: $CSRF" 2>/dev/null || echo "")
        if echo "$RESULT" | grep -q '"removed":true'; then
            log_ok "بن IP $TARGET_IP حذف شد (از طریق API)"
            exit 0
        fi
    fi

    # روش ۲: حذف مستقیم از SQLite
    log_info "حذف مستقیم از دیتابیس..."
    docker exec "$FW_CONTAINER" rm -f "$DB_PATH" "$DB_PATH-shm" "$DB_PATH-wal"
    docker restart "$FW_CONTAINER" > /dev/null 2>&1
    sleep 3
    log_ok "دیتابیس بازسازی شد و تمام بن‌ها پاک شدند"
    exit 0

else
    # ===== پاکسازی کامل تمام بن‌ها =====
    log_info "پاکسازی کامل تمام IPهای بن شده..."
    echo ""

    echo -e "${YELLOW}روش ۱:${NC} حذف دیتابیس و بازسازی (پاکسازی کامل)"
    echo -e "${YELLOW}روش ۲:${NC} فقط ری‌استارت (بن‌های حافظه پاک می‌شوند)"
    echo ""
    read -p "کدام روش؟ (1=کامل / 2=فقط ری‌استارت) [1]: " METHOD
    METHOD="${METHOD:-1}"

    if [ "$METHOD" = "1" ]; then
        log_info "حذف فایل‌های دیتابیس SQLite..."
        docker exec "$FW_CONTAINER" rm -f "$DB_PATH" "$DB_PATH-shm" "$DB_PATH-wal" 2>/dev/null || true
        log_info "ری‌استارت کانتینر..."
        docker restart "$FW_CONTAINER" > /dev/null 2>&1
        sleep 3
        log_ok "دیتابیس بازسازی شد — لاگین: admin / TestPass123!"
    else
        log_info "ری‌استارت کانتینر..."
        docker restart "$FW_CONTAINER" > /dev/null 2>&1
        sleep 3
        log_ok "ری‌استارت شد (بن‌های SQLite ممکن است باقی بمانند)"
    fi

    echo ""
    log_info "تست لاگین..."
    RESULT=$(curl -s -X POST http://127.0.0.1:9090/login \
        -H "Content-Type: application/json" \
        -d '{"username":"admin","password":"TestPass123!"}' 2>/dev/null)

    if echo "$RESULT" | grep -q '"status":"ok"'; then
        log_ok "لاگین موفق! پنل: http://127.0.0.1:9090"
    elif echo "$RESULT" | grep -q "banned"; then
        log_err "هنوز بن هستید! روش ۱ (حذف دیتابیس) را امتحان کنید."
    else
        log_err "لاگین ناموفق: $RESULT"
    fi
fi
