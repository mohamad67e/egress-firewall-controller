# راهنمای راه‌اندازی Docker — Egress Firewall Controller

## فهرست مطالب
1. [پیش‌نیازها](#1-پیش‌نیازها)
2. [بیلد ایمیج اصلی](#2-بیلد-ایمیج-اصلی)
3. [راه‌اندازی با Docker Compose](#3-راه‌اندازی-با-docker-compose)
4. [محیط تست (Test Environment)](#4-محیط-تست)
5. [ساختار فایل‌ها](#5-ساختار-فایل‌ها)
6. [عیب‌یابی](#6-عیب‌یابی)

---

## 1. پیش‌نیازها

| ابزار | نسخه |
|---|---|
| Docker | 24.0+ |
| Docker Compose | v2.0+ |
| Go (فقط برای بیلد) | 1.23+ |

---

## 2. بیلد ایمیج اصلی

### روش ۱: بیلد با Dockerfile اصلی (چندمرحله‌ای)

```bash
# از ریشه پروژه
docker build -t egress-controller:latest .
```

این Dockerfile دو مرحله دارد:
1. **مرحله Builder:** کامپایل باینری Go (بدون CGo)
2. **مرحله Runtime:** ایمیج Alpine با iptables و باینری نهایی

### روش ۲: بیلد دستی باینری + Dockerfile ساده

اگر Go روی سیستم نصب دارید:

```bash
# کراس‌کامپایل برای لینوکس
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o egress-ctrl-linux .

# سپس ایمیج بسازید
docker build -f Dockerfile.test -t egress-controller:latest .
```

> **نکته:** `Dockerfile.test` از باینری pre-built استفاده می‌کند (نیازی به image گولنگ در build نیست).

### روش ۳: بیلد با Docker Compose

```bash
docker compose build
```

---

## 3. راه‌اندازی با Docker Compose

### فایل `docker-compose.yml` (پروداکشن)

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
      FW_ADMIN_PASS_FILE: /run/secrets/fw_admin_pass   # اختیاری (Docker Secrets)
      FW_ALLOWED_IPS: "127.0.0.1/32,172.16.0.0/12,10.0.0.0/8"
      # FW_TRUSTED_PROXIES: "172.19.0.1"  # اگر پشت Nginx هستید
    ports:
      - "9090:9090"
    volumes:
      - egress_data:/data
    networks:
      - egress_net
    read_only: true
    tmpfs:
      - /tmp

  # کانتینرهای Odoo با اشتراک شبکه فایروال
  # odoo_web:
  #   image: odoo:17
  #   network_mode: "service:egress_fw"
  #   depends_on:
  #     - egress_fw

networks:
  egress_net:
    driver: bridge

volumes:
  egress_data:
```

### راه‌اندازی

```bash
docker compose up -d --build
```

### متغیرهای محیطی

| متغیر | پیش‌فرض | توضیح |
|---|---|---|
| `FW_DATA_PATH` | `/data/egress.db` | مسیر دیتابیس SQLite |
| `FW_ADMIN_USER` | `admin` | نام کاربری ادمین |
| `FW_ADMIN_PASS` | `changeme` | رمز عبور ادمین |
| `FW_ADMIN_PASS_FILE` | — | مسیر فایل Docker Secret برای رمز |
| `FW_ALLOWED_IPS` | `127.0.0.1/32,172.16.0.0/12,10.0.0.0/8` | IPهای مجاز دسترسی به پنل/API |
| `FW_TRUSTED_PROXIES` | — | IP پروکسی‌های مورد اعتماد (برای X-Real-IP) |
| `FW_LISTEN_ADDR` | `:9090` | آدرس و پورت گوش‌دهنده |

### Docker Secrets (روش امن‌تر)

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

## 4. محیط تست

### اجرا

```bash
docker compose -f docker-compose.test.yml up -d --build
```

### کانتینرهای محیط تست

| کانتینر | نقش |
|---|---|
| `test_egress_fw` | کنترلر فایروال (پورت 9090) |
| `test_ubuntu_client` | کلاینت شبیه‌ساز Odoo (network namespace مشترک) |

### اطلاعات دسترسی

| مورد | مقدار |
|---|---|
| آدرس پنل | `http://127.0.0.1:9090` |
| نام کاربری | `admin` |
| رمز عبور | `TestPass123!` |

### اجرای تست خودکار

```bash
chmod +x test_egress.sh
./test_egress.sh
```

### پاکسازی محیط تست

```bash
docker compose -f docker-compose.test.yml down -v
```

### رفع مشکل DNS در محیط تست

اگر DNS کار نمی‌کرد (`Could not resolve host`):

```bash
# بررسی اشتراک network namespace
docker exec test_ubuntu_client ip link show | grep eth

# اگر eth0 نبود، کل محیط را بازسازی کنید:
docker compose -f docker-compose.test.yml down
docker compose -f docker-compose.test.yml up -d --build
```

> **مهم:** فقط `restart` کافی نیست. حتماً `down` و سپس `up` اجرا کنید.

---

## 5. ساختار فایل‌ها

```
egress-controller/
├── main.go                      نقطه ورود
├── go.mod / go.sum
├── internal/
│   ├── store/store.go           ذخیره‌سازی SQLite
│   ├── security/security.go     امنیت (session, brute-force, rate-limit)
│   ├── firewall/manager.go      موتور iptables + NFLOG
│   ├── telemetry/sniffer.go     دریافت بسته‌ها از NFLOG
│   └── api/
│       ├── server.go            REST API + middleware
│       └── login.go             صفحه لاگین
├── web/index.html               داشبورد وب
├── Dockerfile                   ایمیج چندمرحله‌ای (بیلد کامل)
├── Dockerfile.test              ایمیج با باینری pre-built
├── Dockerfile.client            ایمیج کلاینت تست
├── docker-compose.yml           محیط پروداکشن
├── docker-compose.test.yml      محیط تست
├── test_egress.sh               اسکریپت تست E2E
├── unban.sh                     پاکسازی IPهای بن شده
└── docs/
    ├── DOCKER_GUIDE.md          این فایل
    └── API_GUIDE.md             راهنمای API و پنل
```

---

## 6. عیب‌یابی

### مشکل: `dmesg` در کانتینر کار نمی‌کند
**راه‌حل:** از NFLOG استفاده می‌شود (نیازی به `dmesg` نیست). فقط `NET_ADMIN` کافی است.

### مشکل: `fatal error: deadlock` در SQLite
**راه‌حل:** فایل‌های دیتابیس را حذف و ری‌استارت کنید:
```bash
docker exec egress_fw rm -f /data/egress.db*
docker restart egress_fw
```

### مشکل: لاگین موفق نیست (IP banned)
**راه‌حل:** اسکریپت `unban.sh` را اجرا کنید:
```bash
./unban.sh
```

### مشکل: ترافیک IPv6 از فایروال عبور می‌کند
**راه‌حل:** `ip6tables` به صورت خودکار در حالت Strict ترافیک IPv6 را مسدود می‌کند.

### مشکل: کانتینر Odoo به اینترنت دسترسی ندارد
**بررسی:**
```bash
# آیا network namespace مشترک است؟
docker exec odoo_web ip link show | grep eth

# آیا قوانین iptables اعمال شده؟
docker exec egress_fw iptables -L EGRESS_CTRL -n -v

# آیا DNS کار می‌کند؟
docker exec odoo_web nslookup google.com
```
