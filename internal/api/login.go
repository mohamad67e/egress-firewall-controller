package api

const loginPageHTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ورود — کنترلر فایروال</title>
<style>
:root {
  --bg: #0b1120; --card: #151f32; --border: #1e2d4a;
  --accent: #3b82f6; --accent-hover: #2563eb;
  --text: #e2e8f0; --dim: #8494b0;
  --red: #ef4444; --green: #10b981;
}
* { margin:0; padding:0; box-sizing:border-box; }
body {
  font-family: 'Segoe UI', Tahoma, sans-serif;
  background: var(--bg);
  color: var(--text);
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  position: relative;
  overflow: hidden;
}
/* Animated background */
body::before {
  content: '';
  position: absolute;
  width: 600px; height: 600px;
  background: radial-gradient(circle, rgba(59,130,246,.08) 0%, transparent 70%);
  top: -200px; right: -200px;
  animation: float 8s ease-in-out infinite;
}
body::after {
  content: '';
  position: absolute;
  width: 400px; height: 400px;
  background: radial-gradient(circle, rgba(16,185,129,.06) 0%, transparent 70%);
  bottom: -100px; left: -100px;
  animation: float 10s ease-in-out infinite reverse;
}
@keyframes float {
  0%, 100% { transform: translate(0, 0) scale(1); }
  50% { transform: translate(30px, -30px) scale(1.1); }
}
.login-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 20px;
  padding: 40px;
  width: 380px;
  max-width: 90vw;
  box-shadow: 0 20px 60px rgba(0,0,0,.4);
  position: relative;
  z-index: 1;
}
.logo {
  text-align: center;
  margin-bottom: 32px;
}
.logo-icon {
  width: 64px; height: 64px;
  background: linear-gradient(135deg, var(--accent), #6366f1);
  border-radius: 16px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 28px;
  margin-bottom: 12px;
  box-shadow: 0 8px 24px rgba(59,130,246,.3);
}
.logo h1 {
  font-size: 18px;
  font-weight: 700;
  margin-bottom: 4px;
}
.logo p {
  font-size: 12px;
  color: var(--dim);
}
.form-group {
  margin-bottom: 18px;
}
.form-group label {
  display: block;
  font-size: 12px;
  color: var(--dim);
  margin-bottom: 6px;
  font-weight: 600;
}
.input-wrap {
  position: relative;
}
.input-wrap .icon {
  position: absolute;
  right: 14px;
  top: 50%;
  transform: translateY(-50%);
  font-size: 18px;
  opacity: .5;
}
input[type="text"], input[type="password"] {
  width: 100%;
  padding: 12px 42px 12px 14px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: rgba(0,0,0,.2);
  color: var(--text);
  font-family: inherit;
  font-size: 14px;
  outline: none;
  transition: .2s;
}
input:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(59,130,246,.15);
}
.btn-login {
  width: 100%;
  padding: 13px;
  background: var(--accent);
  color: #fff;
  border: none;
  border-radius: 10px;
  font-family: inherit;
  font-size: 15px;
  font-weight: 700;
  cursor: pointer;
  transition: .2s;
  margin-top: 8px;
}
.btn-login:hover {
  background: var(--accent-hover);
  transform: translateY(-1px);
  box-shadow: 0 8px 24px rgba(59,130,246,.3);
}
.btn-login:active { transform: translateY(0); }
.btn-login:disabled {
  opacity: .5;
  cursor: not-allowed;
  transform: none;
}
.error-msg {
  background: rgba(239,68,68,.1);
  border: 1px solid rgba(239,68,68,.3);
  color: #fca5a5;
  padding: 10px 14px;
  border-radius: 8px;
  font-size: 12px;
  margin-top: 14px;
  display: none;
  align-items: center;
  gap: 8px;
  animation: shake .4s ease;
}
.error-msg.show { display: flex; }
@keyframes shake {
  0%, 100% { transform: translateX(0); }
  25% { transform: translateX(-6px); }
  75% { transform: translateX(6px); }
}
.warning-msg {
  background: rgba(245,158,11,.1);
  border: 1px solid rgba(245,158,11,.3);
  color: #fde68a;
  padding: 10px 14px;
  border-radius: 8px;
  font-size: 12px;
  margin-top: 14px;
  display: none;
  align-items: center;
  gap: 8px;
}
.warning-msg.show { display: flex; }
.attempts-info {
  text-align: center;
  font-size: 11px;
  color: var(--dim);
  margin-top: 16px;
}
.attempts-bar {
  width: 100%;
  height: 4px;
  background: var(--border);
  border-radius: 2px;
  margin-top: 6px;
  overflow: hidden;
}
.attempts-bar .fill {
  height: 100%;
  border-radius: 2px;
  transition: width .3s;
}
.footer {
  text-align: center;
  margin-top: 24px;
  font-size: 11px;
  color: var(--dim);
}
.loading {
  display: none;
  width: 20px; height: 20px;
  border: 2px solid rgba(255,255,255,.3);
  border-top-color: #fff;
  border-radius: 50%;
  animation: spin .6s linear infinite;
  margin: 0 auto;
}
@keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>

<div class="login-card">
  <div class="logo">
    <div class="logo-icon">🛡️</div>
    <h1>کنترلر فایروال خروجی</h1>
    <p>برای ادامه وارد شوید</p>
  </div>

  <form id="loginForm" onsubmit="return handleLogin(event)">
    <div class="form-group">
      <label>نام کاربری</label>
      <div class="input-wrap">
        <span class="icon">👤</span>
        <input type="text" id="username" autocomplete="username" required autofocus placeholder="admin">
      </div>
    </div>

    <div class="form-group">
      <label>رمز عبور</label>
      <div class="input-wrap">
        <span class="icon">🔒</span>
        <input type="password" id="password" autocomplete="current-password" required placeholder="••••••••">
      </div>
    </div>

    <button type="submit" class="btn-login" id="loginBtn">
      <span id="btnText">ورود به سیستم</span>
      <div class="loading" id="btnLoading"></div>
    </button>

    <div class="error-msg" id="errorMsg">
      <span>❌</span>
      <span id="errorText">نام کاربری یا رمز عبور اشتباه است</span>
    </div>

    <div class="warning-msg" id="warningMsg">
      <span>⚠️</span>
      <span id="warningText"></span>
    </div>

    <div class="attempts-info" id="attemptsInfo" style="display:none">
      <span>تعداد تلاش‌های ناموفق: <strong id="attemptCount">0</strong> از 4</span>
      <div class="attempts-bar">
        <div class="fill" id="attemptsFill" style="width:0%;background:var(--green)"></div>
      </div>
    </div>
  </form>

  <div class="footer">
    Egress Firewall Controller v2.0 | مبتنی بر NFLOG + SQLite
  </div>
</div>

<script>
var failCount = 0;
var locked = false;

async function handleLogin(e) {
  e.preventDefault();
  if (locked) return false;

  var username = document.getElementById('username').value;
  var password = document.getElementById('password').value;

  // UI: loading state
  document.getElementById('btnText').style.display = 'none';
  document.getElementById('btnLoading').style.display = 'block';
  document.getElementById('loginBtn').disabled = true;
  document.getElementById('errorMsg').classList.remove('show');
  document.getElementById('warningMsg').classList.remove('show');

  try {
    var res = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username, password: password })
    });

    // UI: reset button
    document.getElementById('btnText').style.display = 'block';
    document.getElementById('btnLoading').style.display = 'none';
    document.getElementById('loginBtn').disabled = false;

    if (res.ok) {
      window.location.href = '/';
      return false;
    }

    // Handle errors
    failCount++;
    updateAttemptsBar();

    if (res.status === 429) {
      locked = true;
      document.getElementById('warningText').textContent =
        'به دلیل تلاش‌های ناموفق، IP شما مسدود شد. لطفاً بعداً تلاش کنید.';
      document.getElementById('warningMsg').classList.add('show');
      document.getElementById('loginBtn').disabled = true;
      document.getElementById('loginBtn').textContent = 'مسدود شده';
    } else if (failCount >= 3) {
      document.getElementById('errorText').textContent =
        'نام کاربری یا رمز عبور اشتباه است. ' + (4 - failCount) + ' تلاش باقی مانده.';
      document.getElementById('errorMsg').classList.add('show');
    } else {
      document.getElementById('errorText').textContent =
        'نام کاربری یا رمز عبور اشتباه است.';
      document.getElementById('errorMsg').classList.add('show');
    }
  } catch(ex) {
    document.getElementById('btnText').style.display = 'block';
    document.getElementById('btnLoading').style.display = 'none';
    document.getElementById('loginBtn').disabled = false;
    document.getElementById('errorText').textContent = 'خطا در ارتباط با سرور';
    document.getElementById('errorMsg').classList.add('show');
  }

  return false;
}

function updateAttemptsBar() {
  var info = document.getElementById('attemptsInfo');
  var count = document.getElementById('attemptCount');
  var fill = document.getElementById('attemptsFill');
  info.style.display = 'block';
  count.textContent = failCount;
  var pct = (failCount / 4) * 100;
  fill.style.width = pct + '%';
  if (failCount >= 3) {
    fill.style.background = 'var(--red)';
  } else if (failCount >= 2) {
    fill.style.background = 'var(--yellow)';
  } else {
    fill.style.background = 'var(--green)';
  }
}
</script>
</body>
</html>`
