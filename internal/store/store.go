package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

type Mode string

const (
	ModeStrict   Mode = "strict"
	ModeBypass   Mode = "bypass"
	ModeDisabled Mode = "disabled"
)

type Rule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Target      string    `json:"target"`
	Protocol    string    `json:"protocol"`
	Port        string    `json:"port"`
	Enabled     bool      `json:"enabled"`
	ResolvedIPs []string  `json:"resolved_ips"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type User struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

type APIToken struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Hash      string    `json:"hash"`
	Scope     string    `json:"scope"`
	CreatedAt time.Time `json:"created_at"`
}

type BanRecord struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

type AuditRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	ClientIP  string    `json:"client_ip"`
	Username  string    `json:"username,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

type State struct {
	Mode          Mode              `json:"mode"`
	BypassUntil   time.Time         `json:"bypass_until,omitempty"`
	Rules         []Rule            `json:"rules"`
	KnownDomainIP map[string]string `json:"known_domain_ip"`
	Users         map[string]User   `json:"users"`
	APITokens     []APIToken        `json:"api_tokens"`
	Bans          []BanRecord       `json:"bans,omitempty"`
	AuditLog      []AuditRecord     `json:"audit_log,omitempty"`
}

type Store struct {
	mu     sync.RWMutex
	db     *sql.DB
	dbPath string
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rules (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL DEFAULT '',
    target       TEXT NOT NULL,
    protocol     TEXT NOT NULL DEFAULT 'tcp',
    port         TEXT NOT NULL DEFAULT '',
    enabled      INTEGER NOT NULL DEFAULT 1,
    resolved_ips TEXT NOT NULL DEFAULT '[]',
    updated_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    hash       TEXT NOT NULL,
    scope      TEXT NOT NULL DEFAULT 'readonly',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domain_ips (
    ip     TEXT PRIMARY KEY,
    domain TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bans (
    ip         TEXT PRIMARY KEY,
    reason     TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event     TEXT NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    username  TEXT NOT NULL DEFAULT '',
    detail    TEXT NOT NULL DEFAULT ''
);
`

func NewStore(dbPath string) (*Store, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set WAL mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set busy_timeout: %w", err)
	}

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	s := &Store{db: db, dbPath: dbPath}

	// Seed default settings if not present
	_ = s.ensureSetting("mode", string(ModeStrict))
	_ = s.ensureSetting("bypass_until", "")

	return s, nil
}

func (s *Store) ensureSetting(key, value string) error {
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`, key, value)
	return err
}

func (s *Store) getSetting(key string) string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	return v
}

func (s *Store) setSetting(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) GetState() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getStateLocked()
}

func (s *Store) getStateLocked() State {
	st := State{
		Mode:          ModeStrict,
		Rules:         []Rule{},
		KnownDomainIP: make(map[string]string),
		Users:         make(map[string]User),
		APITokens:     []APIToken{},
	}

	// Settings
	st.Mode = Mode(s.getSetting("mode"))
	if bu := s.getSetting("bypass_until"); bu != "" {
		if t, err := time.Parse(time.RFC3339, bu); err == nil {
			st.BypassUntil = t
		}
	}

	// Rules
	rows, err := s.db.Query(`SELECT id, name, target, protocol, port, enabled, resolved_ips, updated_at FROM rules`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var r Rule
			var enabled int
			var resolvedJSON, updatedAt string
			if err := rows.Scan(&r.ID, &r.Name, &r.Target, &r.Protocol, &r.Port,
				&enabled, &resolvedJSON, &updatedAt); err == nil {
				r.Enabled = enabled == 1
				_ = json.Unmarshal([]byte(resolvedJSON), &r.ResolvedIPs)
				r.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
				st.Rules = append(st.Rules, r)
			}
		}
	}

	// Domain IPs
	rows2, err := s.db.Query(`SELECT ip, domain FROM domain_ips`)
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var ip, domain string
			if rows2.Scan(&ip, &domain) == nil {
				st.KnownDomainIP[ip] = domain
			}
		}
	}

	// Users
	rows3, err := s.db.Query(`SELECT username, password_hash FROM users`)
	if err == nil {
		defer rows3.Close()
		for rows3.Next() {
			var u User
			if rows3.Scan(&u.Username, &u.PasswordHash) == nil {
				st.Users[u.Username] = u
			}
		}
	}

	// API Tokens
	rows4, err := s.db.Query(`SELECT id, name, hash, scope, created_at FROM api_tokens`)
	if err == nil {
		defer rows4.Close()
		for rows4.Next() {
			var t APIToken
			var createdAt string
			if rows4.Scan(&t.ID, &t.Name, &t.Hash, &t.Scope, &createdAt) == nil {
				t.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
				st.APITokens = append(st.APITokens, t)
			}
		}
	}

	return st
}

// UpdateState applies fn to a fresh state snapshot and persists all changes.
func (s *Store) UpdateState(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.getStateLocked()
	if err := fn(&st); err != nil {
		return err
	}
	return s.persistLocked(&st)
}

func (s *Store) persistLocked(st *State) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Settings (inside transaction to avoid deadlock with MaxOpenConns=1)
	_, _ = tx.Exec(
		`INSERT INTO settings (key, value) VALUES ('mode', ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(st.Mode))
	if st.BypassUntil.IsZero() {
		_, _ = tx.Exec(
			`INSERT INTO settings (key, value) VALUES ('bypass_until', '')
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
	} else {
		_, _ = tx.Exec(
			`INSERT INTO settings (key, value) VALUES ('bypass_until', ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			st.BypassUntil.Format(time.RFC3339))
	}

	// Rules: clear and re-insert
	if _, err := tx.Exec(`DELETE FROM rules`); err != nil {
		return err
	}
	for _, r := range st.Rules {
		resolved, _ := json.Marshal(r.ResolvedIPs)
		enabled := 0
		if r.Enabled {
			enabled = 1
		}
		_, err := tx.Exec(
			`INSERT INTO rules (id, name, target, protocol, port, enabled, resolved_ips, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Name, r.Target, r.Protocol, r.Port,
			enabled, string(resolved), r.UpdatedAt.Format(time.RFC3339))
		if err != nil {
			return err
		}
	}

	// Domain IPs
	if _, err := tx.Exec(`DELETE FROM domain_ips`); err != nil {
		return err
	}
	for ip, domain := range st.KnownDomainIP {
		_, err := tx.Exec(`INSERT OR REPLACE INTO domain_ips (ip, domain) VALUES (?, ?)`, ip, domain)
		if err != nil {
			return err
		}
	}

	// Users
	if _, err := tx.Exec(`DELETE FROM users`); err != nil {
		return err
	}
	for _, u := range st.Users {
		_, err := tx.Exec(`INSERT INTO users (username, password_hash) VALUES (?, ?)`,
			u.Username, u.PasswordHash)
		if err != nil {
			return err
		}
	}

	// API Tokens
	if _, err := tx.Exec(`DELETE FROM api_tokens`); err != nil {
		return err
	}
	for _, t := range st.APITokens {
		_, err := tx.Exec(
			`INSERT INTO api_tokens (id, name, hash, scope, created_at) VALUES (?, ?, ?, ?, ?)`,
			t.ID, t.Name, t.Hash, t.Scope, t.CreatedAt.Format(time.RFC3339))
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

// SaveBans persists bans to the database.
func (s *Store) SaveBans(bans []BanRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM bans`); err != nil {
		return err
	}
	for _, b := range bans {
		_, err := tx.Exec(`INSERT OR REPLACE INTO bans (ip, reason, expires_at) VALUES (?, ?, ?)`,
			b.IP, b.Reason, b.ExpiresAt.Format(time.RFC3339))
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadBans loads persisted bans.
func (s *Store) LoadBans() []BanRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []BanRecord
	rows, err := s.db.Query(`SELECT ip, reason, expires_at FROM bans`)
	if err != nil {
		return result
	}
	defer rows.Close()
	for rows.Next() {
		var b BanRecord
		var exp string
		if rows.Scan(&b.IP, &b.Reason, &exp) == nil {
			b.ExpiresAt, _ = time.Parse(time.RFC3339, exp)
			if time.Now().Before(b.ExpiresAt) {
				result = append(result, b)
			}
		}
	}
	return result
}

// SaveAuditLog persists audit entries.
func (s *Store) SaveAuditLog(entries []AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM audit_log`); err != nil {
		return err
	}
	for _, a := range entries {
		_, err := tx.Exec(
			`INSERT INTO audit_log (timestamp, event, client_ip, username, detail) VALUES (?, ?, ?, ?, ?)`,
			a.Timestamp.Format(time.RFC3339), a.Event, a.ClientIP, a.Username, a.Detail)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadAuditLog loads persisted audit entries.
func (s *Store) LoadAuditLog() []AuditRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []AuditRecord
	rows, err := s.db.Query(
		`SELECT timestamp, event, client_ip, username, detail FROM audit_log ORDER BY id DESC`)
	if err != nil {
		return result
	}
	defer rows.Close()
	for rows.Next() {
		var a AuditRecord
		var ts string
		if rows.Scan(&ts, &a.Event, &a.ClientIP, &a.Username, &a.Detail) == nil {
			a.Timestamp, _ = time.Parse(time.RFC3339, ts)
			result = append(result, a)
		}
	}
	return result
}

// AppendAudit inserts a single audit entry directly.
func (s *Store) AppendAudit(a AuditRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(
		`INSERT INTO audit_log (timestamp, event, client_ip, username, detail) VALUES (?, ?, ?, ?, ?)`,
		a.Timestamp.Format(time.RFC3339), a.Event, a.ClientIP, a.Username, a.Detail)
	// Trim old entries (keep last 500)
	_, _ = s.db.Exec(
		`DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 500)`)
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// DB returns the underlying *sql.DB (for migrations etc.).
func (s *Store) DB() *sql.DB {
	return s.db
}

// IsEmpty reports whether the store has no rules and no users.
func (s *Store) IsEmpty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ruleCount, userCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM rules`).Scan(&ruleCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&userCount)
	return ruleCount == 0 && userCount == 0
}

// PurgeOldBans removes expired bans.
func (s *Store) PurgeOldBans() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM bans WHERE expires_at < ?`, time.Now().Format(time.RFC3339))
}

// Helper to check if target is a domain (not IP/CIDR).
func IsDomain(target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	if strings.Contains(target, "/") {
		return false
	}
	// Quick check: if it parses as IP, not a domain
	if strings.Count(target, ":") == 0 {
		parts := strings.Split(target, ".")
		if len(parts) == 4 {
			isIP := true
			for _, p := range parts {
				if len(p) > 3 || len(p) == 0 {
					isIP = false
					break
				}
				for _, c := range p {
					if c < '0' || c > '9' {
						isIP = false
						break
					}
				}
			}
			if isIP {
				return false
			}
		}
	}
	return strings.Contains(target, ".")
}
