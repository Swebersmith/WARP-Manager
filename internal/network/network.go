package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const (
	MaxSpeedTestBytes = 10 * 1024 * 1024 // 10 MiB hard cap
	MaxResponseBytes  = 256 * 1024
)

var (
	ErrSSRFBlocked    = errors.New("request blocked by SSRF policy: private, loopback, link-local, or metadata address is not allowed")
	ErrInvalidURL     = errors.New("invalid URL: only public http:// and https:// URLs are allowed")
	ErrBusySpeedTest  = errors.New("another speed test is already in progress")
	blockedHostSuffix = []string{".local", ".internal", ".localhost", ".lan", ".home.arpa"}
	blockedExactHost  = map[string]bool{
		"localhost":                true,
		"metadata.google.internal": true,
		"metadata":                 true,
		"instance-data":            true,
	}
	reservedPrefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
		"2001:db8::/32",
		"fd00:ec2::254/128",
	})
)

func mustParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPublicIP returns true only if ip is a globally routable public address.
func IsPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, pfx := range reservedPrefixes {
		if pfx.Contains(ip) {
			return false
		}
	}
	return true
}

// ValidatePublicURL validates URL syntax, scheme, hostname, and resolved IPs against SSRF.
func ValidatePublicURL(ctx context.Context, rawURL string) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u == nil || u.Host == "" {
		return nil, ErrInvalidURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ErrInvalidURL
	}
	if u.User != nil {
		return nil, ErrInvalidURL
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, ErrInvalidURL
	}
	if blockedExactHost[host] {
		return nil, ErrSSRFBlocked
	}
	for _, suf := range blockedHostSuffix {
		if strings.HasSuffix(host, suf) {
			return nil, ErrSSRFBlocked
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !IsPublicIP(addr) {
			return nil, ErrSSRFBlocked
		}
		return u, nil
	}

	// Resolve DNS and confirm every returned IP is public.
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		// DNS failure is not SSRF, let caller handle resolution error separately if needed,
		// unless it's clearly a blocked hostname (already checked above).
		return u, nil
	}
	for _, ip := range ips {
		if !IsPublicIP(ip) {
			return nil, ErrSSRFBlocked
		}
	}
	return u, nil
}

// EgressReport contains network diagnostic details for one egress path (native or WARP).
type EgressReport struct {
	Egress     string    `json:"egress"` // "native" or "warp"
	Available  bool      `json:"available"`
	IPv4       string    `json:"ipv4,omitempty"`
	IPv6       string    `json:"ipv6,omitempty"`
	Country    string    `json:"country,omitempty"`
	Region     string    `json:"region,omitempty"`
	City       string    `json:"city,omitempty"`
	ASN        string    `json:"asn,omitempty"`
	Org        string    `json:"org,omitempty"`
	WARPStatus string    `json:"warp_status,omitempty"` // "on", "plus", "off"
	Colo       string    `json:"colo,omitempty"`        // Cloudflare PoP datacenter
	LatencyMs  int64     `json:"latency_ms"`
	DNSOK      bool      `json:"dns_ok"`
	DNSMs      int64     `json:"dns_ms"`
	Error      string    `json:"error,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
}

// SiteCheckResult reports connectivity to a target URL over native and/or WARP egress.
type SiteCheckResult struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	NativeOK   bool   `json:"native_ok"`
	NativeCode int    `json:"native_code,omitempty"`
	NativeMs   int64  `json:"native_ms,omitempty"`
	NativeErr  string `json:"native_err,omitempty"`
	WARPOK     bool   `json:"warp_ok"`
	WARPCode   int    `json:"warp_code,omitempty"`
	WARPMs     int64  `json:"warp_ms,omitempty"`
	WARPErr    string `json:"warp_err,omitempty"`
}

// SpeedTestResult captures an actively triggered bounded download test.
type SpeedTestResult struct {
	Egress     string    `json:"egress"`
	OK         bool      `json:"ok"`
	Bytes      int64     `json:"bytes"`
	DurationMs int64     `json:"duration_ms"`
	Mbps       float64   `json:"mbps"`
	Error      string    `json:"error,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
}

// QuickSite describes a preset connectivity test site.
type QuickSite struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// QuickSites returns the recommended quick check targets.
func QuickSites() []QuickSite {
	return []QuickSite{
		{ID: "my_telegram", Name: "my.telegram.org", URL: "https://my.telegram.org"},
		{ID: "telegram", Name: "Telegram", URL: "https://telegram.org"},
		{ID: "chatgpt", Name: "ChatGPT", URL: "https://chatgpt.com"},
		{ID: "google", Name: "Google", URL: "https://www.google.com/generate_204"},
		{ID: "youtube", Name: "YouTube", URL: "https://www.youtube.com/generate_204"},
		{ID: "github", Name: "GitHub", URL: "https://github.com"},
	}
}

// Tester executes safe dual-egress probes, site checks, and bounded speed tests.
type Tester struct {
	speedMu      sync.Mutex
	speedRunning bool
	lastMu       sync.RWMutex
	lastNative   *EgressReport
	lastWARP     *EgressReport
}

// NewTester creates a network diagnostic tester.
func NewTester() *Tester {
	return &Tester{}
}

// LastReports returns cached last dual-egress probe results (if any).
func (t *Tester) LastReports() (*EgressReport, *EgressReport) {
	t.lastMu.RLock()
	defer t.lastMu.RUnlock()
	return t.lastNative, t.lastWARP
}

// ProbeWARPQuick checks whether a local SOCKS5 proxy responds to Cloudflare trace with warp=on/plus.
func (t *Tester) ProbeWARPQuick(ctx context.Context, socksAddr string, username, password string) error {
	client, err := t.newClient(socksAddr, username, password, 8*time.Second)
	if err != nil {
		return err
	}
	trace, _, err := fetchCFTrace(ctx, client)
	if err != nil {
		return err
	}
	w := strings.ToLower(trace["warp"])
	if w != "on" && w != "plus" {
		return fmt.Errorf("cloudflare trace reported warp=%q instead of on/plus", trace["warp"])
	}
	return nil
}

// CheckEgress collects IPv4/IPv6, Geo/ASN/ISP, Cloudflare WARP trace, latency, and DNS health.
func (t *Tester) CheckEgress(ctx context.Context, egress string, socksAddr, username, password string) EgressReport {
	rep := EgressReport{
		Egress:    egress,
		CheckedAt: time.Now().UTC(),
	}
	client, err := t.newClient(socksAddr, username, password, 10*time.Second)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}

	// DNS check (native resolver timing)
	dnsStart := time.Now()
	if addrs, dnsErr := net.DefaultResolver.LookupHost(ctx, "www.cloudflare.com"); dnsErr == nil && len(addrs) > 0 {
		rep.DNSOK = true
		rep.DNSMs = time.Since(dnsStart).Milliseconds()
	}

	// Cloudflare trace for WARP status, colo, latency, and fallback IP
	trace, latMs, err := fetchCFTrace(ctx, client)
	if err != nil {
		rep.Error = fmt.Sprintf("cloudflare trace failed: %v", err)
		t.cacheReport(rep)
		return rep
	}
	rep.Available = true
	rep.LatencyMs = latMs
	rep.WARPStatus = trace["warp"]
	rep.Colo = trace["colo"]
	if traceIP := trace["ip"]; traceIP != "" {
		if addr, err := netip.ParseAddr(traceIP); err == nil {
			if addr.Is4() {
				rep.IPv4 = addr.String()
			} else {
				rep.IPv6 = addr.String()
			}
		}
	}
	if rep.Country == "" {
		rep.Country = trace["loc"]
	}

	// Parallel IPv4, IPv6, and Geo/ASN lookup with short bounded timeouts.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wg.Add(3)
	go func() {
		defer wg.Done()
		c4, _ := t.newClient(socksAddr, username, password, 6*time.Second)
		if ip := fetchPlainIP(ctx, c4, "https://api4.ipify.org"); ip != "" {
			mu.Lock()
			rep.IPv4 = ip
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		c6, _ := t.newClient(socksAddr, username, password, 5*time.Second)
		if ip := fetchPlainIP(ctx, c6, "https://api6.ipify.org"); ip != "" {
			mu.Lock()
			rep.IPv6 = ip
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		cGeo, _ := t.newClient(socksAddr, username, password, 7*time.Second)
		info := fetchIPInfo(ctx, cGeo)
		mu.Lock()
		if info.Country != "" {
			rep.Country = info.Country
		}
		rep.Region = info.Region
		rep.City = info.City
		rep.ASN = info.ASN
		rep.Org = info.Org
		mu.Unlock()
	}()
	wg.Wait()

	t.cacheReport(rep)
	return rep
}

func (t *Tester) cacheReport(rep EgressReport) {
	cp := rep
	t.lastMu.Lock()
	if rep.Egress == "warp" {
		t.lastWARP = &cp
	} else {
		t.lastNative = &cp
	}
	t.lastMu.Unlock()
}

// CheckURL tests a single URL (with strict SSRF protection) via native and optionally WARP.
func (t *Tester) CheckURL(ctx context.Context, name, rawURL, socksAddr, username, password string) (SiteCheckResult, error) {
	u, err := ValidatePublicURL(ctx, rawURL)
	if err != nil {
		return SiteCheckResult{}, err
	}
	res := SiteCheckResult{
		Name: name,
		URL:  u.String(),
	}
	if res.Name == "" {
		res.Name = u.Hostname()
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := t.newClient("", "", "", 8*time.Second)
		if err != nil {
			res.NativeErr = err.Error()
			return
		}
		code, ms, err := probeHTTP(ctx, c, u.String())
		res.NativeCode = code
		res.NativeMs = ms
		if err != nil {
			res.NativeErr = err.Error()
		} else {
			res.NativeOK = code >= 200 && code < 500
		}
	}()

	if socksAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := t.newClient(socksAddr, username, password, 8*time.Second)
			if err != nil {
				res.WARPErr = err.Error()
				return
			}
			code, ms, err := probeHTTP(ctx, c, u.String())
			res.WARPCode = code
			res.WARPMs = ms
			if err != nil {
				res.WARPErr = err.Error()
			} else {
				res.WARPOK = code >= 200 && code < 500
			}
		}()
	}
	wg.Wait()
	return res, nil
}

// RunSpeedTest performs an actively triggered, bounded (<=10MB, <=12s) single-concurrency download test.
func (t *Tester) RunSpeedTest(ctx context.Context, egress, socksAddr, username, password string, bytesCount int64) (SpeedTestResult, error) {
	t.speedMu.Lock()
	if t.speedRunning {
		t.speedMu.Unlock()
		return SpeedTestResult{}, ErrBusySpeedTest
	}
	t.speedRunning = true
	t.speedMu.Unlock()
	defer func() {
		t.speedMu.Lock()
		t.speedRunning = false
		t.speedMu.Unlock()
	}()

	if bytesCount <= 0 || bytesCount > MaxSpeedTestBytes {
		bytesCount = 5 * 1024 * 1024 // Default 5 MiB to be gentle on 1GB VPS & bandwidth
	}
	testCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	client, err := t.newClient(socksAddr, username, password, 12*time.Second)
	if err != nil {
		return SpeedTestResult{Egress: egress, Error: err.Error(), CheckedAt: time.Now().UTC()}, nil
	}

	target := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytesCount)
	req, err := http.NewRequestWithContext(testCtx, http.MethodGet, target, nil)
	if err != nil {
		return SpeedTestResult{Egress: egress, Error: err.Error(), CheckedAt: time.Now().UTC()}, nil
	}
	req.Header.Set("User-Agent", "warp-manager-speedtest")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return SpeedTestResult{Egress: egress, Error: err.Error(), CheckedAt: time.Now().UTC()}, nil
	}
	defer resp.Body.Close()

	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, MaxSpeedTestBytes))
	dur := time.Since(start)
	res := SpeedTestResult{
		Egress:     egress,
		Bytes:      n,
		DurationMs: dur.Milliseconds(),
		CheckedAt:  time.Now().UTC(),
	}
	if err != nil && n == 0 {
		res.Error = err.Error()
		return res, nil
	}
	if dur.Seconds() > 0 {
		res.Mbps = (float64(n) * 8.0 / 1_000_000.0) / dur.Seconds()
		res.OK = true
	}
	return res, nil
}

func (t *Tester) newClient(socksAddr, username, password string, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
	}

	if socksAddr != "" {
		var auth *proxy.Auth
		if username != "" || password != "" {
			auth = &proxy.Auth{User: username, Password: password}
		}
		baseDialer := &net.Dialer{Timeout: 6 * time.Second}
		socksDialer, err := proxy.SOCKS5("tcp", socksAddr, auth, baseDialer)
		if err != nil {
			return nil, fmt.Errorf("create SOCKS5 dialer: %w", err)
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, ErrSSRFBlocked
			}
			if ip, err := netip.ParseAddr(host); err == nil && !IsPublicIP(ip) {
				return nil, ErrSSRFBlocked
			}
			if blockedExactHost[strings.ToLower(host)] {
				return nil, ErrSSRFBlocked
			}
			for _, suf := range blockedHostSuffix {
				if strings.HasSuffix(strings.ToLower(host), suf) {
					return nil, ErrSSRFBlocked
				}
			}
			if cd, ok := socksDialer.(proxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return socksDialer.Dial(network, addr)
		}
	} else {
		baseDialer := &net.Dialer{Timeout: 6 * time.Second}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, ErrSSRFBlocked
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if !IsPublicIP(ip) {
					return nil, ErrSSRFBlocked
				}
				return baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !IsPublicIP(ip) {
					return nil, ErrSSRFBlocked
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("no reachable public IP")
		}
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			if _, err := ValidatePublicURL(req.Context(), req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}, nil
}

func fetchCFTrace(ctx context.Context, client *http.Client) (map[string]string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "warp-manager")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	lat := time.Since(start).Milliseconds()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return nil, lat, err
	}
	out := make(map[string]string)
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out, lat, nil
}

func fetchPlainIP(ctx context.Context, client *http.Client, endpoint string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if _, err := netip.ParseAddr(s); err == nil {
		return s
	}
	return ""
}

type ipGeoInfo struct {
	Country string
	Region  string
	City    string
	ASN     string
	Org     string
}

func fetchIPInfo(ctx context.Context, client *http.Client) ipGeoInfo {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err != nil {
		return ipGeoInfo{}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return ipGeoInfo{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ipGeoInfo{}
	}
	var raw struct {
		Country string `json:"country"`
		Region  string `json:"region"`
		City    string `json:"city"`
		Org     string `json:"org"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32*1024)).Decode(&raw); err != nil {
		return ipGeoInfo{}
	}
	asn, org := "", raw.Org
	if strings.HasPrefix(raw.Org, "AS") {
		parts := strings.SplitN(raw.Org, " ", 2)
		asn = parts[0]
		if len(parts) > 1 {
			org = parts[1]
		}
	}
	return ipGeoInfo{
		Country: raw.Country,
		Region:  raw.Region,
		City:    raw.City,
		ASN:     asn,
		Org:     org,
	}
}

func probeHTTP(ctx context.Context, client *http.Client, target string) (int, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; warp-manager/1.0)")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, time.Since(start).Milliseconds(), err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024))
	return resp.StatusCode, time.Since(start).Milliseconds(), nil
}
