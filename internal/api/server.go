package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"egress-controller/internal/firewall"
	"egress-controller/internal/security"
	"egress-controller/internal/store"
	"egress-controller/internal/telemetry"

	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	store          *store.Store
	fw             *firewall.Manager
	collector      *telemetry.Collector
	webHTML        []byte
	sessions       *security.SessionManager
	rateLimiter    *security.RateLimiter
	bruteForce     *security.BruteForceProtector
	audit          *security.AuditLogger
	allowedIPs     []*net.IPNet
	trustedProxies []*net.IPNet
}

func NewServer(st *store.Store, fw *firewall.Manager, col *telemetry.Collector, webHTML []byte) *Server {
	s := &Server{
		store:       st,
		fw:          fw,
		collector:   col,
		webHTML:     webHTML,
		sessions:    security.NewSessionManager(2 * time.Hour),
		rateLimiter: security.NewRateLimiter(),
		bruteForce:  security.NewBruteForceProtector(),
		audit:       security.NewAuditLogger(500),
	}

	rawIPs := getEnvOrFile("FW_ALLOWED_IPS")
	if rawIPs == "" {
		rawIPs = "127.0.0.1/32,172.16.0.0/12,10.0.0.0/8"
	}
	for _, item := range strings.Split(rawIPs, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			item += "/32"
		}
		if _, cidr, err := net.ParseCIDR(item); err == nil {
			s.allowedIPs = append(s.allowedIPs, cidr)
		}
	}

	rawProxies := getEnvOrFile("FW_TRUSTED_PROXIES")
	if rawProxies != "" {
		for _, item := range strings.Split(rawProxies, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if !strings.Contains(item, "/") {
				item += "/32"
			}
			if _, cidr, err := net.ParseCIDR(item); err == nil {
				s.trustedProxies = append(s.trustedProxies, cidr)
			}
		}
	}

	s.ensureAdminUser()
	s.loadPersistedSecurity()
	go s.periodicPersistSecurity()
	return s
}

// periodicPersistSecurity saves bans and audit log to disk every 30 seconds.
func (s *Server) periodicPersistSecurity() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		s.persistSecurity()
	}
}

// getEnvOrFile reads a config value from a Docker Secrets file (envKey_FILE)
// first, then falls back to the regular environment variable.
func getEnvOrFile(envKey string) string {
	if filePath := os.Getenv(envKey + "_FILE"); filePath != "" {
		if data, err := os.ReadFile(filePath); err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return strings.TrimSpace(os.Getenv(envKey))
}

func (s *Server) ensureAdminUser() {
	st := s.store.GetState()
	if len(st.Users) > 0 {
		return
	}
	username := getEnvOrFile("FW_ADMIN_USER")
	if username == "" {
		username = "admin"
	}
	password := getEnvOrFile("FW_ADMIN_PASS")
	if password == "" {
		password = "changeme"
		log.Println("WARNING: FW_ADMIN_PASS not set; using default 'changeme'. Change it immediately.")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		log.Fatalf("failed to hash admin password: %v", err)
	}
	_ = s.store.UpdateState(func(st *store.State) error {
		st.Users[username] = store.User{Username: username, PasswordHash: string(hash)}
		return nil
	})
	log.Printf("Admin user '%s' created", username)
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

func (s *Server) Router() http.Handler {
	mux := http.NewServeMux()

	// Internal probe — IP whitelist only
	mux.HandleFunc("GET /api/v1/probe", s.ipOnly(s.handleProbe))

	// Auth endpoints
	mux.HandleFunc("POST /login", s.loginLimiter(s.handleLogin))
	mux.HandleFunc("POST /logout", s.auth(s.handleLogout))
	mux.HandleFunc("GET /login", s.ipOnly(s.handleLoginPage))

	// Security management
	mux.HandleFunc("GET /api/v1/security/bans", s.auth(s.handleListBans))
	mux.HandleFunc("DELETE /api/v1/security/bans/{ip}", s.auth(s.handleUnban))
	mux.HandleFunc("GET /api/v1/security/tokens", s.auth(s.handleListTokens))
	mux.HandleFunc("POST /api/v1/security/tokens", s.auth(s.handleCreateToken))
	mux.HandleFunc("DELETE /api/v1/security/tokens/{id}", s.auth(s.handleDeleteToken))
	mux.HandleFunc("POST /api/v1/security/password", s.auth(s.handleChangePassword))
	mux.HandleFunc("GET /api/v1/security/audit", s.auth(s.handleAuditLog))
	mux.HandleFunc("GET /api/v1/export", s.auth(s.handleExportRules))
	mux.HandleFunc("POST /api/v1/import", s.auth(s.csrf(s.handleImportRules)))

	// Firewall & telemetry
	mux.HandleFunc("GET /", s.auth(s.handleUI))
	mux.HandleFunc("GET /api/v1/status", s.auth(s.handleStatus))
	mux.HandleFunc("POST /api/v1/mode", s.auth(s.csrf(s.handleSetMode)))
	mux.HandleFunc("GET /api/v1/rules", s.auth(s.handleGetRules))
	mux.HandleFunc("POST /api/v1/rules", s.auth(s.csrf(s.handleAddRule)))
	mux.HandleFunc("POST /api/v1/rules/batch", s.auth(s.csrf(s.handleBatchAddRules)))
	mux.HandleFunc("POST /api/v1/rules/toggle", s.auth(s.csrf(s.handleToggleRule)))
	mux.HandleFunc("PUT /api/v1/rules", s.auth(s.csrf(s.handleEditRule)))
	mux.HandleFunc("DELETE /api/v1/rules", s.auth(s.csrf(s.handleDeleteRule)))
	mux.HandleFunc("POST /api/v1/rules/sync-dns", s.auth(s.csrf(s.handleSyncDNS)))
	mux.HandleFunc("GET /api/v1/logs", s.auth(s.handleGetLogs))
	mux.HandleFunc("DELETE /api/v1/logs", s.auth(s.csrf(s.handleClearLogs)))
	mux.HandleFunc("POST /api/v1/test", s.auth(s.handleTest))

	return s.ipOnlyHandler(s.globalLimiter(mux))
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

type ctxKey string

const ctxUserKey ctxKey = "user"

func (s *Server) clientIP(r *http.Request) string {
	return security.ClientIP(r, s.trustedProxies)
}

// loadPersistedSecurity restores bans and audit log from SQLite on startup.
func (s *Server) loadPersistedSecurity() {
	for _, b := range s.store.LoadBans() {
		s.bruteForce.RestoreBan(b.IP, b.Reason, b.ExpiresAt)
	}
	for _, a := range s.store.LoadAuditLog() {
		s.audit.RestoreEntry(a.Timestamp, a.Event, a.ClientIP, a.Username, a.Detail)
	}
}

// persistSecurity saves current bans and audit log to SQLite.
func (s *Server) persistSecurity() {
	bans := s.bruteForce.ListBans()
	banRecords := make([]store.BanRecord, 0, len(bans))
	for _, b := range bans {
		banRecords = append(banRecords, store.BanRecord{IP: b.IP, Reason: b.Reason, ExpiresAt: b.ExpiresAt})
	}
	_ = s.store.SaveBans(banRecords)

	auditEntries := s.audit.Entries(500)
	auditRecords := make([]store.AuditRecord, 0, len(auditEntries))
	for _, a := range auditEntries {
		auditRecords = append(auditRecords, store.AuditRecord{
			Timestamp: a.Timestamp, Event: a.Event, ClientIP: a.ClientIP,
			Username: a.Username, Detail: a.Detail,
		})
	}
	_ = s.store.SaveAuditLog(auditRecords)
}

func (s *Server) isIPAllowed(r *http.Request) bool {
	ip := net.ParseIP(s.clientIP(r))
	if ip == nil {
		return false
	}
	for _, cidr := range s.allowedIPs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) ipOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isIPAllowed(r) {
			s.audit.Log("ip_blocked", s.clientIP(r), "", "not in whitelist")
			http.Error(w, "Forbidden IP", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) ipOnlyHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isIPAllowed(r) {
			s.audit.Log("ip_blocked", s.clientIP(r), "", "not in whitelist")
			http.Error(w, "Forbidden IP", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) globalLimiter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if !s.rateLimiter.Allow("global:"+ip, 1.0, 60) {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) loginLimiter(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)

		if ban := s.bruteForce.IsBanned(ip); ban != nil {
			w.Header().Set("Retry-After", "900")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error": "IP banned due to brute-force",
				"until": ban.ExpiresAt,
			})
			return
		}

		if !s.rateLimiter.Allow("login:"+ip, 20.0/60.0, 20) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}

		next(w, r)
	}
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)

		if ban := s.bruteForce.IsBanned(ip); ban != nil {
			w.Header().Set("Retry-After", "900")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error": "IP banned",
				"until": ban.ExpiresAt,
			})
			return
		}

		// 1. Bearer token
		if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Bearer ") {
			token := strings.TrimPrefix(ah, "Bearer ")
			tokenHash := security.HashToken(token)
			st := s.store.GetState()
			for _, t := range st.APITokens {
				if security.TokenEqual(t.Hash, tokenHash) {
					if t.Scope == "readonly" && r.Method != "GET" && r.Method != "HEAD" {
						http.Error(w, "Forbidden (read-only token)", http.StatusForbidden)
						return
					}
					next(w, r)
					return
				}
			}
			tarpit, banned := s.bruteForce.RecordFailure(ip, "bearer:"+tokenHash[:8])
			if tarpit {
				time.Sleep(s.bruteForce.DelayFor(ip, "bearer:"+tokenHash[:8]))
			}
			if banned {
				s.audit.Log("ip_banned", ip, "", "invalid API token")
			}
			http.Error(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		// 2. Session cookie
		if cookie, err := r.Cookie("session"); err == nil && cookie.Value != "" {
			if sess := s.sessions.Get(cookie.Value); sess != nil {
				next(w, r)
				return
			}
		}

		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}
}

// csrf validates the X-CSRF-Token header for state-changing requests when
// authenticated via session cookie. Bearer-token and basic-auth requests are
// exempt (they are not browser-driven).
func (s *Server) csrf(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS" {
			next(w, r)
			return
		}
		// Bearer / Basic are exempt
		if r.Header.Get("Authorization") != "" {
			next(w, r)
			return
		}
		cookie, err := r.Cookie("session")
		if err != nil {
			http.Error(w, "CSRF: missing session", http.StatusForbidden)
			return
		}
		sess := s.sessions.Get(cookie.Value)
		if sess == nil {
			http.Error(w, "CSRF: invalid session", http.StatusForbidden)
			return
		}
		token := r.Header.Get("X-CSRF-Token")
		if token == "" || !security.TokenEqual(token, sess.CSRFToken) {
			s.audit.Log("csrf_violation", s.clientIP(r), sess.Username, r.URL.Path)
			http.Error(w, "CSRF token mismatch", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// ---------------------------------------------------------------------------
// Auth handlers
// ---------------------------------------------------------------------------

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(loginPageHTML))
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	st := s.store.GetState()
	user, ok := st.Users[req.Username]
	if !ok {
		// burn time to prevent user enumeration
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$fakefakefakefakefakefakefakefakefakefakefakefakefake"), []byte(req.Password))
		tarpit, banned := s.bruteForce.RecordFailure(ip, req.Username)
		if tarpit {
			time.Sleep(2 * time.Second)
		}
		if banned {
			s.audit.Log("ip_banned", ip, req.Username, "brute-force login")
		}
		s.audit.Log("login_failed", ip, req.Username, "user not found")
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		tarpit, banned := s.bruteForce.RecordFailure(ip, req.Username)
		if tarpit {
			time.Sleep(2 * time.Second)
		}
		if banned {
			s.audit.Log("ip_banned", ip, req.Username, "brute-force login")
		}
		s.audit.Log("login_failed", ip, req.Username, "bad password")
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	s.bruteForce.RecordSuccess(ip, req.Username)
	s.audit.Log("login_success", ip, req.Username, "")

	sess := s.sessions.Create(req.Username)
	isSecure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"

	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   7200,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    sess.CSRFToken,
		Path:     "/",
		HttpOnly: false,
		Secure:   isSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   7200,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"username":  req.Username,
		"csrf_token": sess.CSRFToken,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("session"); err == nil {
		s.sessions.Revoke(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: "", Path: "/", MaxAge: -1})
	s.audit.Log("logout", s.clientIP(r), "", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// ---------------------------------------------------------------------------
// Security handlers
// ---------------------------------------------------------------------------

func (s *Server) handleListBans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.bruteForce.ListBans())
}

func (s *Server) handleUnban(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if ip == "" {
		http.Error(w, "ip parameter required", http.StatusBadRequest)
		return
	}
	removed := s.bruteForce.Unban(ip)
	s.audit.Log("unban", s.clientIP(r), "", ip)
	s.persistSecurity()
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed, "ip": ip})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
	type safeToken struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		Scope     string    `json:"scope"`
		CreatedAt time.Time `json:"created_at"`
	}
	result := make([]safeToken, 0, len(st.APITokens))
	for _, t := range st.APITokens {
		result = append(result, safeToken{ID: t.ID, Name: t.Name, Scope: t.Scope, CreatedAt: t.CreatedAt})
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Scope != "readonly" && req.Scope != "admin" {
		req.Scope = "readonly"
	}
	plainToken := randomToken(32)
	id := randomToken(8)

	newToken := store.APIToken{
		ID:        id,
		Name:      req.Name,
		Hash:      security.HashToken(plainToken),
		Scope:     req.Scope,
		CreatedAt: time.Now(),
	}
	err := s.store.UpdateState(func(st *store.State) error {
		st.APITokens = append(st.APITokens, newToken)
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("token_created", s.clientIP(r), "", req.Name)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         id,
		"name":       req.Name,
		"scope":      req.Scope,
		"api_token":  plainToken,
		"notice":     "Save this token now; it will not be shown again.",
	})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.UpdateState(func(st *store.State) error {
		filtered := st.APITokens[:0]
		for _, t := range st.APITokens {
			if t.ID != id {
				filtered = append(filtered, t)
			}
		}
		st.APITokens = filtered
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("token_deleted", s.clientIP(r), "", id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	st := s.store.GetState()
	user, ok := st.Users[req.Username]
	if !ok {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.OldPassword)); err != nil {
		s.audit.Log("password_change_failed", s.clientIP(r), req.Username, "bad old password")
		http.Error(w, "invalid old password", http.StatusUnauthorized)
		return
	}
	if len(req.NewPassword) < 8 {
		http.Error(w, "new password must be at least 8 characters", http.StatusBadRequest)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	err = s.store.UpdateState(func(st *store.State) error {
		st.Users[req.Username] = store.User{Username: req.Username, PasswordHash: string(hash)}
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Invalidate all existing sessions after password change
	s.sessions.RevokeAll()
	s.audit.Log("password_changed", s.clientIP(r), req.Username, "all sessions revoked")
	writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed"})
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.audit.Entries(200))
}

func (s *Server) handleExportRules(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
	export := map[string]any{
		"rules": st.Rules,
		"mode":  st.Mode,
	}
	s.audit.Log("rules_exported", s.clientIP(r), "", "")
	w.Header().Set("Content-Disposition", "attachment; filename=egress-rules.json")
	writeJSON(w, http.StatusOK, export)
}

func (s *Server) handleImportRules(w http.ResponseWriter, r *http.Request) {
	var importData struct {
		Rules []store.Rule `json:"rules"`
		Mode  store.Mode   `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&importData); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	err := s.store.UpdateState(func(st *store.State) error {
		if len(importData.Rules) > 0 {
			st.Rules = importData.Rules
		}
		if importData.Mode != "" {
			st.Mode = importData.Mode
		}
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("rules_imported", s.clientIP(r), "",
		fmt.Sprintf("%d rules", len(importData.Rules)))
	_ = s.fw.SyncDNSAndApply()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "imported",
		"rules_count": len(importData.Rules),
	})
}

// ---------------------------------------------------------------------------
// Firewall / telemetry handlers
// ---------------------------------------------------------------------------

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(s.webHTML)
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"mode":   st.Mode,
		"time":   time.Now(),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
	logs := s.collector.GetLogs("DROP")
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":          st.Mode,
		"bypass_until":  st.BypassUntil,
		"rules_count":   len(st.Rules),
		"dropped_count": len(logs),
		"bans_count":    len(s.bruteForce.ListBans()),
	})
}

func (s *Server) handleSetMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode       store.Mode `json:"mode"`
		TTLMinutes int        `json:"ttl_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.fw.SetMode(req.Mode, req.TTLMinutes); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("mode_changed", s.clientIP(r), "", string(req.Mode))
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetState().Rules)
}

func (s *Server) handleAddRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Target   string `json:"target"`
		Protocol string `json:"protocol"`
		Port     string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		http.Error(w, "target is required", http.StatusBadRequest)
		return
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	newRule := store.Rule{
		ID:        hex.EncodeToString(b),
		Name:      req.Name,
		Target:    req.Target,
		Protocol:  strings.ToLower(req.Protocol),
		Port:      strings.TrimSpace(req.Port),
		Enabled:   true,
		UpdatedAt: time.Now(),
	}

	err := s.store.UpdateState(func(st *store.State) error {
		st.Rules = append(st.Rules, newRule)
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("rule_added", s.clientIP(r), "", req.Target)
	_ = s.fw.SyncDNSAndApply()
	writeJSON(w, http.StatusCreated, newRule)
}

func (s *Server) handleBatchAddRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets  string `json:"targets"`  // one per line: domain, IP, or CIDR
		Protocol string `json:"protocol"` // tcp, udp, icmp, all
		Ports    string `json:"ports"`    // comma-separated: "443" or "80,443" or "8000:8010"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Targets) == "" {
		http.Error(w, "targets is required", http.StatusBadRequest)
		return
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}

	lines := strings.Split(req.Targets, "\n")
	portList := strings.TrimSpace(req.Ports)
	if portList == "" {
		portList = ""
	}

	var created []store.Rule
	var skipped []string

	for _, line := range lines {
		target := strings.TrimSpace(line)
		if target == "" || strings.HasPrefix(target, "#") {
			continue
		}
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		newRule := store.Rule{
			ID:        hex.EncodeToString(b),
			Name:      "Batch: " + target,
			Target:    target,
			Protocol:  strings.ToLower(req.Protocol),
			Port:      portList,
			Enabled:   true,
			UpdatedAt: time.Now(),
		}
		created = append(created, newRule)
	}

	if len(created) == 0 {
		http.Error(w, "no valid targets found", http.StatusBadRequest)
		return
	}

	err := s.store.UpdateState(func(st *store.State) error {
		st.Rules = append(st.Rules, created...)
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.audit.Log("batch_rules_added", s.clientIP(r), "",
		fmt.Sprintf("%d rules (ports: %s)", len(created), portList))
	_ = s.fw.SyncDNSAndApply()
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":     "created",
		"created":    len(created),
		"skipped":    skipped,
		"rules":      created,
	})
}

func (s *Server) handleToggleRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	err := s.store.UpdateState(func(st *store.State) error {
		for i := range st.Rules {
			if st.Rules[i].ID == id {
				st.Rules[i].Enabled = !st.Rules[i].Enabled
				break
			}
		}
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("rule_toggled", s.clientIP(r), "", id)
	_ = s.fw.ApplyRules()
	writeJSON(w, http.StatusOK, map[string]string{"status": "toggled"})
}

func (s *Server) handleEditRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Target   string `json:"target"`
		Protocol string `json:"protocol"`
		Port     string `json:"port"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.ID == "" || req.Target == "" {
		http.Error(w, "id and target are required", http.StatusBadRequest)
		return
	}
	if req.Protocol == "" {
		req.Protocol = "tcp"
	}

	found := false
	err := s.store.UpdateState(func(st *store.State) error {
		for i := range st.Rules {
			if st.Rules[i].ID == req.ID {
				st.Rules[i].Name = req.Name
				st.Rules[i].Target = req.Target
				st.Rules[i].Protocol = strings.ToLower(req.Protocol)
				st.Rules[i].Port = strings.TrimSpace(req.Port)
				if req.Enabled != nil {
					st.Rules[i].Enabled = *req.Enabled
				}
				st.Rules[i].UpdatedAt = time.Now()
				found = true
				break
			}
		}
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "rule not found", http.StatusNotFound)
		return
	}
	s.audit.Log("rule_edited", s.clientIP(r), "", req.Target)
	_ = s.fw.SyncDNSAndApply()
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	err := s.store.UpdateState(func(st *store.State) error {
		filtered := st.Rules[:0]
		for _, rule := range st.Rules {
			if rule.ID != id {
				filtered = append(filtered, rule)
			}
		}
		st.Rules = filtered
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("rule_deleted", s.clientIP(r), "", id)
	_ = s.fw.ApplyRules()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSyncDNS(w http.ResponseWriter, r *http.Request) {
	if err := s.fw.SyncDNSAndApply(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit.Log("dns_synced", s.clientIP(r), "", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	writeJSON(w, http.StatusOK, s.collector.GetLogs(action))
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	s.collector.Clear()
	s.audit.Log("logs_cleared", s.clientIP(r), "", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target   string `json:"target"`
		Port     string `json:"port"`
		Protocol string `json:"protocol"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok, resolved, latency, err := firewall.TestConnection(req.Protocol, req.Target, req.Port)
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allowed":     ok,
		"resolved_ip": resolved,
		"latency_ms":  latency,
		"error":       errMsg,
	})
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
