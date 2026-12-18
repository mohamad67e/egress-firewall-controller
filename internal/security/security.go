package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Session management
// ---------------------------------------------------------------------------

type Session struct {
	Token     string
	Username  string
	CSRFToken string
	ExpiresAt time.Time
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	ttl      time.Duration
}

func NewSessionManager(ttl time.Duration) *SessionManager {
	sm := &SessionManager{
		sessions: make(map[string]*Session),
		ttl:      ttl,
	}
	go sm.cleanup()
	return sm
}

func (sm *SessionManager) Create(username string) *Session {
	token := randomHex(32)
	csrf := randomHex(32)
	sess := &Session{
		Token:     token,
		Username:  username,
		CSRFToken: csrf,
		ExpiresAt: time.Now().Add(sm.ttl),
	}
	sm.mu.Lock()
	sm.sessions[token] = sess
	sm.mu.Unlock()
	return sess
}

func (sm *SessionManager) Get(token string) *Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	sess, ok := sm.sessions[token]
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil
	}
	return sess
}

func (sm *SessionManager) Revoke(token string) {
	sm.mu.Lock()
	delete(sm.sessions, token)
	sm.mu.Unlock()
}

func (sm *SessionManager) RevokeAll() {
	sm.mu.Lock()
	sm.sessions = make(map[string]*Session)
	sm.mu.Unlock()
}

func (sm *SessionManager) cleanup() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		sm.mu.Lock()
		for k, v := range sm.sessions {
			if now.After(v.ExpiresAt) {
				delete(sm.sessions, k)
			}
		}
		sm.mu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Rate limiter (token bucket per key)
// ---------------------------------------------------------------------------

type bucket struct {
	tokens   float64
	lastFill time.Time
	rate     float64
	capacity float64
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

func NewRateLimiter() *RateLimiter {
	rl := &RateLimiter{buckets: make(map[string]*bucket)}
	go rl.cleanup()
	return rl
}

// Allow reports whether a request for the given key is permitted.
// rate = tokens per second, capacity = burst size.
func (rl *RateLimiter) Allow(key string, rate, capacity float64) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[key]
	if !ok {
		b = &bucket{tokens: capacity, lastFill: time.Now(), rate: rate, capacity: capacity}
		rl.buckets[key] = b
	}
	elapsed := time.Since(b.lastFill).Seconds()
	b.tokens += elapsed * b.rate
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.lastFill = time.Now()
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		for k, b := range rl.buckets {
			if now.Sub(b.lastFill) > 10*time.Minute {
				delete(rl.buckets, k)
			}
		}
		rl.mu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Brute-force protector
// ---------------------------------------------------------------------------

type failureRecord struct {
	count        int
	firstAt      time.Time
	delayedUntil time.Time
}

type Ban struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

type BruteForceProtector struct {
	mu       sync.Mutex
	failures map[string]*failureRecord // key: ip|username
	bans     map[string]Ban            // ip -> ban
}

const (
	tarpitThreshold  = 3
	shortBanCount    = 4
	longBanCount     = 15
	shortBanDuration = 30 * time.Minute
	longBanDuration  = 24 * time.Hour
	failureWindow    = 1 * time.Hour
)

func NewBruteForceProtector() *BruteForceProtector {
	bfp := &BruteForceProtector{
		failures: make(map[string]*failureRecord),
		bans:     make(map[string]Ban),
	}
	go bfp.cleanup()
	return bfp
}

// IsBanned returns the active ban for the IP, or nil.
func (b *BruteForceProtector) IsBanned(ip string) *Ban {
	b.mu.Lock()
	defer b.mu.Unlock()
	ban, ok := b.bans[ip]
	if !ok || time.Now().After(ban.ExpiresAt) {
		if ok {
			delete(b.bans, ip)
		}
		return nil
	}
	return &ban
}

// RecordFailure records a failed auth attempt. Returns whether a tarpit
// delay should be applied and whether the IP was just banned.
func (b *BruteForceProtector) RecordFailure(ip, username string) (tarpit bool, justBanned bool) {
	key := ip + "|" + username
	now := time.Now()

	b.mu.Lock()
	defer b.mu.Unlock()

	rec, ok := b.failures[key]
	if !ok || now.Sub(rec.firstAt) > failureWindow {
		rec = &failureRecord{firstAt: now}
		b.failures[key] = rec
	}
	rec.count++

	if rec.count >= longBanCount {
		b.bans[ip] = Ban{IP: ip, Reason: "brute-force long ban", ExpiresAt: now.Add(longBanDuration)}
		delete(b.failures, key)
		log.Printf("SECURITY AUDIT: long ban for IP %s (user=%s) after %d failures", ip, username, rec.count)
		return true, true
	}
	if rec.count >= shortBanCount {
		b.bans[ip] = Ban{IP: ip, Reason: "brute-force short ban", ExpiresAt: now.Add(shortBanDuration)}
		delete(b.failures, key)
		log.Printf("SECURITY AUDIT: short ban for IP %s (user=%s) after %d failures", ip, username, rec.count)
		return true, true
	}
	if rec.count >= tarpitThreshold {
		rec.delayedUntil = now.Add(2 * time.Second)
		return true, false
	}
	return false, false
}

// RecordSuccess resets the failure counter for the key.
func (b *BruteForceProtector) RecordSuccess(ip, username string) {
	key := ip + "|" + username
	b.mu.Lock()
	delete(b.failures, key)
	b.mu.Unlock()
}

// DelayFor returns the tarpit delay remaining, if any.
func (b *BruteForceProtector) DelayFor(ip, username string) time.Duration {
	key := ip + "|" + username
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.failures[key]
	if !ok {
		return 0
	}
	d := time.Until(rec.delayedUntil)
	if d < 0 {
		return 0
	}
	return d
}

// ListBans returns all active bans.
func (b *BruteForceProtector) ListBans() []Ban {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	result := make([]Ban, 0)
	for ip, ban := range b.bans {
		if now.Before(ban.ExpiresAt) {
			result = append(result, ban)
		} else {
			delete(b.bans, ip)
		}
	}
	return result
}

// Unban removes a ban for the given IP.
func (b *BruteForceProtector) Unban(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.bans[ip]
	delete(b.bans, ip)
	return ok
}

// RestoreBan restores a ban from persisted state.
func (b *BruteForceProtector) RestoreBan(ip, reason string, expiresAt time.Time) {
	b.mu.Lock()
	b.bans[ip] = Ban{IP: ip, Reason: reason, ExpiresAt: expiresAt}
	b.mu.Unlock()
}

func (b *BruteForceProtector) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		b.mu.Lock()
		now := time.Now()
		for ip, ban := range b.bans {
			if now.After(ban.ExpiresAt) {
				delete(b.bans, ip)
			}
		}
		for k, rec := range b.failures {
			if now.Sub(rec.firstAt) > failureWindow {
				delete(b.failures, k)
			}
		}
		b.mu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Audit logger
// ---------------------------------------------------------------------------

type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	ClientIP  string    `json:"client_ip"`
	Username  string    `json:"username,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

type AuditLogger struct {
	mu   sync.RWMutex
	logs []AuditEntry
	max  int
}

func NewAuditLogger(max int) *AuditLogger {
	return &AuditLogger{logs: make([]AuditEntry, 0, max), max: max}
}

func (a *AuditLogger) Log(event, clientIP, username, detail string) {
	entry := AuditEntry{
		Timestamp: time.Now(),
		Event:     event,
		ClientIP:  clientIP,
		Username:  username,
		Detail:    detail,
	}
	log.Printf("SECURITY AUDIT: %s ip=%s user=%s detail=%s", event, clientIP, username, detail)

	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.logs) >= a.max {
		a.logs = append(a.logs[1:], entry)
	} else {
		a.logs = append(a.logs, entry)
	}
}

func (a *AuditLogger) Entries(limit int) []AuditEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	n := len(a.logs)
	if limit <= 0 || limit > n {
		limit = n
	}
	result := make([]AuditEntry, limit)
	for i := 0; i < limit; i++ {
		result[i] = a.logs[n-1-i]
	}
	return result
}

// RestoreEntry restores an audit entry from persisted state (without re-logging).
func (a *AuditLogger) RestoreEntry(ts time.Time, event, ip, username, detail string) {
	entry := AuditEntry{Timestamp: ts, Event: event, ClientIP: ip, Username: username, Detail: detail}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.logs) >= a.max {
		a.logs = append(a.logs[1:], entry)
	} else {
		a.logs = append(a.logs, entry)
	}
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// HashToken returns the SHA-256 hex digest of the token.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// TokenEqual performs a constant-time comparison of two token strings.
func TokenEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ---------------------------------------------------------------------------
// IP extraction
// ---------------------------------------------------------------------------

// ClientIP extracts the real client IP, honouring X-Real-IP only when the
// request arrives from a trusted proxy (matched via CIDR ranges).
func ClientIP(r *http.Request, trustedCIDRs []*net.IPNet) string {
	remoteIPStr := remoteHost(r.RemoteAddr)
	remoteIP := net.ParseIP(remoteIPStr)
	if remoteIP == nil || len(trustedCIDRs) == 0 {
		return remoteIPStr
	}
	for _, cidr := range trustedCIDRs {
		if cidr.Contains(remoteIP) {
			if xri := r.Header.Get("X-Real-IP"); xri != "" {
				if ip := net.ParseIP(strings.TrimSpace(xri)); ip != nil {
					return ip.String()
				}
			}
			break
		}
	}
	return remoteIPStr
}

func remoteHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
