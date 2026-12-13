# راهنمای API و پنل کاربری — Egress Firewall Controller

## فهرست مطالب
1. [ورود به پنل](#1-ورود-به-پنل)
2. [داشبورد](#2-داشبورد)
3. [مدیریت قوانین](#3-مدیریت-قوانین)
4. [افزودن گروهی (Batch)](#4-افزودن-گروهی)
5. [تله‌متری](#5-تله‌متری)
6. [تست اتصال](#6-تست-اتصال)
7. [امنیت](#7-امنیت)
8. [REST API](#8-rest-api)
9. [نمونه‌های curl](#9-نمونه‌های-curl)

---

## 1. ورود به پنل

آدرس: `http://<IP-SERVER>:9090`

| فیلد | مقدار پیش‌فرض |
|---|---|
| نام کاربری | `admin` |
| رمز عبور | `TestPass123!` (در محیط تست) |

**نکات امنیتی:**
- بعد از **۴ تلاش ناموفق**، IP شما **۳۰ دقیقه** مسدود می‌شود
- نشست (Session) بعد از **۲ ساعت** منقضی می‌شود
- رمز عبور را از تب **تنظیمات** تغییر دهید

---

## 2. داشبورد

در صفحه اصلی ۴ کارت آماری مشاهده می‌کنید:

| کارت | توضیح |
|---|---|
| **قوانین فعال** | تعداد قوانین فعال |
| **بسته‌های مسدودشده** | تعداد DROP در تله‌متری |
| **IPهای مسدود** | IPهای بن شده توسط Anti Brute-Force |
| **وضعیت سیستم** | حالت فعلی (Strict / Bypass / Disabled) |

### کنترل سریع
- 🟢 **فعال‌سازی قوانین** — حالت Strict (فقط لیست سفید)
- 🟡 **باز موقت** — حالت Bypass با تایمر ۱۵ دقیقه
- 🔴 **غیرفعال‌سازی** — عبور آزاد تمام ترافیک
- 🔄 **همگام‌سازی DNS** — به‌روزرسانی IP دامنه‌ها

---

## 3. مدیریت قوانین

### افزودن قانون تکی
1. به تب **قوانین لیست سفید** بروید
2. فیلدها را پر کنید:
   - **عنوان:** نام توصیفی (مثلاً "درگاه پرداخت")
   - **مقصد:** دامنه (`api.sms.ir`)، IP (`1.2.3.4`) یا CIDR (`185.143.232.0/24`)
   - **پروتکل:** TCP / UDP / ICMP / ALL
   - **پورت:** `443` یا `80,443` یا `8000:8010`
3. دکمه **افزودن** را بزنید

### ویرایش قانون
- دکمه ✏️ کنار هر قانون → Modal ویرایش باز می‌شود
- فیلدها را تغییر دهید و **ذخیره تغییرات** را بزنید

### فعال/غیرفعال کردن
- **Toggle** کنار هر قانون: سبز = فعال، خاکستری = غیرفعال

### حذف قانون
- دکمه 🗑️ کنار هر قانون

### Export / Import
- **📥 Export:** دانلود فایل JSON قوانین
- **📤 Import:** بازیابی قوانین از فایل JSON

---

## 4. افزودن گروهی (Batch)

در تب **قوانین**، بخش **افزودن گروهی** را پیدا کنید.

### نحوه استفاده
1. در textarea، هر خط یک دامنه یا IP وارد کنید:
```
api.sms.ir
parspack.com
94.182.186.11
8.8.8.8
185.143.232.0/24
# این خط نادیده گرفته می‌شود
```
2. **پروتکل** را انتخاب کنید (TCP / UDP / ICMP / ALL)
3. **پورت‌ها** را وارد کنید: `443` یا `80,443` یا `8000:8010`
4. دکمه **افزودن گروهی** را بزنید

**نتیجه:** برای هر خط، یک قانون با پورت‌های مشخص‌شده ایجاد و فعال می‌شود.

---

## 5. تله‌متری

تب **تله‌متری** نمایش‌دهنده بسته‌های شبکه ثبت‌شده است.

| ستون | توضیح |
|---|---|
| **زمان** | زمان ثبت بسته |
| **وضعیت** | `DROP` (مسدود) / `BYPASS` (عبور) / `DNS` (کوئری DNS) |
| **مبدا** | IP و نام کانتینر مبدا |
| **مقصد** | IP و پورت مقصد |
| **دامنه / مغایرت** | دامنه مرتبط یا هشدار مغایرت DNS |
| **اقدام** | دکمه‌های "باز کردن" و "به‌روزرسانی DNS" |

### دکمه‌ها
- 🔄 **به‌روزرسانی** — بارگذاری مجدد لاگ‌ها
- 🗑️ **پاک‌سازی** — حذف تمام لاگ‌ها
- ⏸️ **خودکار** — روشن/خاموش کردن به‌روزرسانی خودکار (هر ۵ ثانیه)

### هشدار مغایرت DNS
وقتی دامنه‌ای در لیست سفید IP عوض کرده باشد، هشدار قرمز نمایش داده می‌شود:
- **به‌روزرسانی DNS:** قانون دامنه را با IP جدید به‌روز می‌کند

---

## 6. تست اتصال

تب **تست اتصال** — تست واقعی از داخل سرور:

| فیلد | توضیح |
|---|---|
| مقصد | دامنه یا IP |
| پروتکل | TCP / UDP |
| پورت | پورت مقصد (پیش‌فرض: 443) |

نتیجه شامل: وضعیت اتصال (موفق/ناموفق)، IP متصل‌شده، و زمان پاسخ.

---

## 7. امنیت

### IPهای مسدودشده
- مشاهده IPهای بن شده توسط Anti Brute-Force
- **رفع مسدودیت:** دکمه کنار هر IP

### توکن‌های API
- ایجاد توکن با سطح دسترسی `readonly` یا `admin`
- توکن فقط **یک‌بار** نمایش داده می‌شود — ذخیره کنید
- استفاده: `Authorization: Bearer <TOKEN>`

### لاگ حسابرسی
- رویدادهای امنیتی: ورود، خروج، تغییر قوانین، بن شدن IPها

### تغییر رمز عبور
در تب **تنظیمات** → فرم تغییر رمز:
- نام کاربری
- رمز فعلی
- رمز جدید (حداقل ۸ کاراکتر)

---

## 8. REST API

### احراز هویت

سه روش:

```bash
# ۱. Bearer Token (پیشنهادی)
curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:9090/api/v1/status

# ۲. Session Cookie (از طریق لاگین وب)
curl -b cookies.txt http://127.0.0.1:9090/api/v1/status

# ۳. Session + CSRF (برای POST/DELETE/PUT)
curl -b cookies.txt -H "X-CSRF-Token: <CSRF>" -X POST ...
```

### اندپوینت‌ها

| متد | مسیر | توضیح |
|---|---|---|
| `GET` | `/api/v1/probe` | بررسی سلامت (بدون احراز هویت) |
| `GET` | `/api/v1/status` | وضعیت کلی سیستم |
| `POST` | `/api/v1/mode` | تغییر حالت (strict/bypass/disabled) |
| `GET` | `/api/v1/rules` | لیست قوانین |
| `POST` | `/api/v1/rules` | افزودن قانون |
| `POST` | `/api/v1/rules/batch` | افزودن گروهی قوانین |
| `PUT` | `/api/v1/rules` | ویرایش قانون |
| `POST` | `/api/v1/rules/toggle?id=` | فعال/غیرفعال کردن قانون |
| `DELETE` | `/api/v1/rules?id=` | حذف قانون |
| `POST` | `/api/v1/rules/sync-dns` | همگام‌سازی DNS |
| `GET` | `/api/v1/logs` | لاگ‌های تله‌متری |
| `DELETE` | `/api/v1/logs` | پاک‌سازی لاگ‌ها |
| `POST` | `/api/v1/test` | تست اتصال |
| `GET` | `/api/v1/export` | خروجی قوانین (JSON) |
| `POST` | `/api/v1/import` | ورود قوانین |
| `GET` | `/api/v1/security/bans` | لیست IPهای مسدود |
| `DELETE` | `/api/v1/security/bans/{ip}` | رفع مسدودیت |
| `GET` | `/api/v1/security/tokens` | لیست توکن‌ها |
| `POST` | `/api/v1/security/tokens` | ایجاد توکن |
| `DELETE` | `/api/v1/security/tokens/{id}` | حذف توکن |
| `POST` | `/api/v1/security/password` | تغییر رمز عبور |
| `GET` | `/api/v1/security/audit` | لاگ حسابرسی |

---

## 9. نمونه‌های curl

### دریافت توکن API
```bash
# لاگین و دریافت CSRF
curl -s -c cookies.txt -X POST http://127.0.0.1:9090/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"TestPass123!"}'

# ایجاد توکن
CSRF=$(grep csrf_token cookies.txt | awk '{print $NF}')
curl -s -b cookies.txt -H "X-CSRF-Token: $CSRF" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/security/tokens \
  -d '{"name":"MyScript","scope":"admin"}'
```

### افزودن قانون تکی
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/rules \
  -d '{"name":"SMS Gateway","target":"api.sms.ir","protocol":"tcp","port":"443"}'
```

### افزودن گروهی قوانین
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

### تغییر حالت به Bypass
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/mode \
  -d '{"mode":"bypass","ttl_minutes":15}'
```

### مشاهده لاگ‌ها
```bash
# همه لاگ‌ها
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/v1/logs

# فقط DROP
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:9090/api/v1/logs?action=DROP"
```

### تست اتصال
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:9090/api/v1/test \
  -d '{"target":"api.sms.ir","port":"443","protocol":"tcp"}'
```

### ویرایش قانون
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -X PUT http://127.0.0.1:9090/api/v1/rules \
  -d '{"id":"RULE_ID","name":"Updated","target":"api.sms.ir","protocol":"tcp","port":"443,587","enabled":true}'
```

### رفع مسدودیت IP
```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -X DELETE http://127.0.0.1:9090/api/v1/security/bans/192.168.1.100
```

---

## نکات مهم

- **CSRF:** تمام درخواست‌های POST/DELETE/PUT با session cookie به هدر `X-CSRF-Token` نیاز دارند
- **Rate Limit:** حداکثر ۶۰ درخواست در دقیقه برای API
- **Brute-Force:** ۴ تلاش ناموفق → بن ۳۰ دقیقه‌ای
- **Bearer Token:** فقط برای GET نیاز نیست CSRF داشته باشد
