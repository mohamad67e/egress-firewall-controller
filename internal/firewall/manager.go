package firewall

import (
	"egress-controller/internal/store"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	chainName        = "EGRESS_CTRL"
	NFLogGroupDrop   = 100
	NFLogGroupBypass = 101
)

type Manager struct {
	mu    sync.Mutex
	store *store.Store
}

func NewManager(st *store.Store) *Manager {
	return &Manager{store: st}
}

func (m *Manager) StartBackgroundWorkers() {
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			st := m.store.GetState()
			if st.Mode == store.ModeBypass && !st.BypassUntil.IsZero() && time.Now().After(st.BypassUntil) {
				_ = m.SetMode(store.ModeStrict, 0)
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			_ = m.SyncDNSAndApply()
		}
	}()
}

func (m *Manager) SetMode(mode store.Mode, ttlMinutes int) error {
	err := m.store.UpdateState(func(st *store.State) error {
		st.Mode = mode
		if mode == store.ModeBypass && ttlMinutes > 0 {
			st.BypassUntil = time.Now().Add(time.Duration(ttlMinutes) * time.Minute)
		} else {
			st.BypassUntil = time.Time{}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return m.ApplyRules()
}

func (m *Manager) SyncDNSAndApply() error {
	err := m.store.UpdateState(func(st *store.State) error {
		for i := range st.Rules {
			ips := resolveTarget(st.Rules[i].Target)
			st.Rules[i].ResolvedIPs = ips
			st.Rules[i].UpdatedAt = time.Now()
			if net.ParseIP(st.Rules[i].Target) == nil && !strings.Contains(st.Rules[i].Target, "/") {
				for _, ip := range ips {
					st.KnownDomainIP[ip] = st.Rules[i].Target
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return m.ApplyRules()
}

func (m *Manager) ApplyRules() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.store.GetState()

	// بستن کامل ترافیک خروجی IPv6 برای جلوگیری از دور زدن قوانین IPv4
	_ = exec.Command("ip6tables", "-F", "OUTPUT").Run()
	_ = exec.Command("ip6tables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT").Run()
	_ = exec.Command("ip6tables", "-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT").Run()
	if st.Mode == store.ModeStrict {
		_ = exec.Command("ip6tables", "-A", "OUTPUT", "-j", "DROP").Run()
	}

	// ایجاد زنجیره اختصاصی IPv4 و اتصال به OUTPUT و FORWARD
	_ = exec.Command("iptables", "-N", chainName).Run()
	for _, parent := range []string{"OUTPUT", "FORWARD"} {
		if err := exec.Command("iptables", "-C", parent, "-j", chainName).Run(); err != nil {
			_ = exec.Command("iptables", "-I", parent, "1", "-j", chainName).Run()
		}
	}

	if err := exec.Command("iptables", "-F", chainName).Run(); err != nil {
		return fmt.Errorf("failed to flush iptables chain: %w", err)
	}

	if st.Mode == store.ModeDisabled {
		return nil
	}

	// قوانین پایه ارتباطات داخلی و DNS (با لاگ NFLOG برای DNS)
	baseRules := [][]string{
		{"-A", chainName, "-o", "lo", "-j", "ACCEPT"},
		{"-A", chainName, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"-A", chainName, "-d", "172.16.0.0/12", "-j", "ACCEPT"},
		{"-A", chainName, "-d", "10.0.0.0/8", "-j", "ACCEPT"},
		{"-A", chainName, "-d", "192.168.0.0/16", "-j", "ACCEPT"},
		// DNS با لاگ برای تشخیص مغایرت و عیب‌یابی
		{"-A", chainName, "-p", "udp", "--dport", "53", "-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NFLogGroupBypass), "--nflog-prefix", "EGRESS_DNS", "--nflog-range", "64"},
		{"-A", chainName, "-p", "udp", "--dport", "53", "-j", "ACCEPT"},
		{"-A", chainName, "-p", "tcp", "--dport", "53", "-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NFLogGroupBypass), "--nflog-prefix", "EGRESS_DNS", "--nflog-range", "64"},
		{"-A", chainName, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"},
	}
	for _, args := range baseRules {
		if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("base rule failed (%v): %s - %w", args, string(out), err)
		}
	}

	// حالت Bypass: ارسال بسته‌های جدید به گروه 101 در NFLOG (حالت Discovery) و اجازه عبور
	if st.Mode == store.ModeBypass {
		_ = exec.Command("iptables", "-A", chainName, "-m", "conntrack", "--ctstate", "NEW",
			"-m", "limit", "--limit", "30/min",
			"-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NFLogGroupBypass),
			"--nflog-prefix", "EGRESS_BYPASS", "--nflog-range", "64").Run()
		return exec.Command("iptables", "-A", chainName, "-j", "ACCEPT").Run()
	}

	// اعمال قوانین لیست سفید کاربر
	for _, r := range st.Rules {
		if !r.Enabled {
			continue
		}
		targets := r.ResolvedIPs
		if len(targets) == 0 {
			targets = resolveTarget(r.Target)
		}
		for _, ip := range targets {
			args := []string{"-A", chainName, "-d", ip}
			if r.Protocol != "" && r.Protocol != "all" {
				args = append(args, "-p", r.Protocol)
				if r.Port != "" {
					if strings.Contains(r.Port, ",") || strings.Contains(r.Port, ":") {
						args = append(args, "-m", "multiport", "--dports", r.Port)
					} else {
						args = append(args, "--dport", r.Port)
					}
				}
			}
			args = append(args, "-j", "ACCEPT")
			if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("rule failed (%s -> %s): %s - %w", r.Name, ip, string(out), err)
			}
		}
	}

	// ارسال ۶۴ بایت اول بسته‌های مسدودشده به سوکت NFLOG گروه 100 برای پارس در Go
	_ = exec.Command("iptables", "-A", chainName,
		"-m", "limit", "--limit", "120/min", "--limit-burst", "30",
		"-j", "NFLOG", "--nflog-group", fmt.Sprintf("%d", NFLogGroupDrop),
		"--nflog-prefix", "EGRESS_DROP", "--nflog-range", "64").Run()

	// مسدودسازی نهایی بسته
	return exec.Command("iptables", "-A", chainName, "-j", "DROP").Run()
}

func TestConnection(protocol, target, port string) (bool, string, int64, error) {
	if protocol == "" {
		protocol = "tcp"
	}
	if port == "" {
		port = "443"
	}
	start := time.Now()
	ips := resolveTarget(target)
	resolvedStr := strings.Join(ips, ", ")

	address := net.JoinHostPort(target, port)
	conn, err := net.DialTimeout(protocol, address, 3*time.Second)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return false, resolvedStr, elapsed, err
	}
	_ = conn.Close()
	return true, resolvedStr, elapsed, nil
}

// CheckDomainMismatch تشخیص دقیق مغایرت IP دامنه در مقابل مسدود بودن پورت
func (m *Manager) CheckDomainMismatch(blockedIP string) (string, bool) {
	st := m.store.GetState()
	if dom, ok := st.KnownDomainIP[blockedIP]; ok {
		return dom + " (Port Blocked)", false
	}

	for _, r := range st.Rules {
		if !r.Enabled {
			continue
		}
		if net.ParseIP(r.Target) == nil && !strings.Contains(r.Target, "/") {
			freshIPs := resolveTarget(r.Target)
			for _, fip := range freshIPs {
				if fip == blockedIP {
					return r.Target + " (New DNS IP)", true
				}
			}
		}
	}

	names, err := net.LookupAddr(blockedIP)
	if err == nil && len(names) > 0 {
		ptr := strings.TrimSuffix(names[0], ".")
		for _, r := range st.Rules {
			if r.Enabled && (strings.Contains(ptr, r.Target) || strings.Contains(r.Target, ptr)) {
				return fmt.Sprintf("%s (PTR: %s)", r.Target, ptr), true
			}
		}
		return "PTR: " + ptr, false
	}
	return "", false
}

func resolveTarget(target string) []string {
	target = strings.TrimSpace(target)
	if net.ParseIP(target) != nil {
		return []string{target}
	}
	if _, _, err := net.ParseCIDR(target); err == nil {
		return []string{target}
	}
	ips, err := net.LookupIP(target)
	if err != nil {
		return nil
	}
	var results []string
	for _, ip := range ips {
		if ipv4 := ip.To4(); ipv4 != nil {
			results = append(results, ipv4.String())
		}
	}
	return results
}
