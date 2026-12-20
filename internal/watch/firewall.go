package watch

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// EnvFeedToken sets the pull-feed authentication secret (used as HTTP
	// Basic Auth password or Bearer token) when not specified in the firewall
	// config file.
	EnvFeedToken = "WEA_WATCH_FEED_TOKEN"
	// EnvFeedUser sets the optional HTTP Basic Auth username for the pull
	// feed. Defaults to "wafad".
	EnvFeedUser = "WEA_WATCH_FEED_USER"
	// EnvMaxBans optionally overrides max_bans when not set in firewall.json,
	// so pull-feed-only deployments can size the ban table to their firewall.
	EnvMaxBans = "WEA_WATCH_MAX_BANS"

	firewallTimeout = 10 * time.Second
	pushQueueSize   = 256
	maxAPIErrorBody = 512
)

// FirewallConfig configures perimeter firewall ban aggregation, authenticated
// pull feeds, and optional real-time REST push targets in wea-watch.
type FirewallConfig struct {
	// Threshold is the fleet-wide blocked hit count within Window needed to
	// promote a non-severe attacker IP. Zero uses DefaultThreshold (5).
	Threshold uint64 `json:"threshold,omitempty"`
	// Window is the observation window (Go duration, e.g. "15m").
	Window string `json:"window,omitempty"`
	// TTL is the active ban duration (Go duration, e.g. "1h").
	TTL string `json:"ttl,omitempty"`
	// MaxBans caps concurrent active bans (default 4096).
	MaxBans int `json:"max_bans,omitempty"`
	// Allowlist lists CIDRs or IPs that may never be banned.
	Allowlist []string `json:"allowlist,omitempty"`
	// AllowPrivate allows banning RFC1918/CGNAT/ULA addresses (for lab use).
	AllowPrivate bool `json:"allow_private,omitempty"`

	// FeedUser is the HTTP Basic Auth username for /v1/feed/* (default "wafad").
	FeedUser string `json:"feed_user,omitempty"`
	// FeedTokenEnv names an environment variable holding the feed secret.
	// Preferred over FeedToken so secrets stay out of config files.
	FeedTokenEnv string `json:"feed_token_env,omitempty"`
	// FeedToken is the feed secret directly (optional; FeedTokenEnv or
	// WEA_WATCH_FEED_TOKEN is preferred).
	FeedToken string `json:"feed_token,omitempty"`

	// Targets lists optional real-time push targets (fortigate, opnsense,
	// mikrotik, webhook).
	Targets []FirewallTarget `json:"targets,omitempty"`
}

// FirewallTarget describes one perimeter firewall or webhook that receives
// real-time ban and unban notifications from wea-watch.
type FirewallTarget struct {
	// Name is a human-readable label for logs and ECS events.
	Name string `json:"name"`
	// Kind is one of: "fortigate", "opnsense", "mikrotik", "webhook".
	Kind string `json:"kind"`
	// URL is the base HTTPS address of the firewall (or full webhook URL).
	URL string `json:"url"`

	// FortiGate fields.
	VDOM     string `json:"vdom,omitempty"`
	Token    string `json:"token,omitempty"`
	TokenEnv string `json:"token_env,omitempty"`

	// OPNsense fields.
	Alias        string `json:"alias,omitempty"`
	APIKey       string `json:"api_key,omitempty"`
	APIKeyEnv    string `json:"api_key_env,omitempty"`
	APISecret    string `json:"api_secret,omitempty"`
	APISecretEnv string `json:"api_secret_env,omitempty"`

	// MikroTik fields.
	List        string `json:"list,omitempty"`
	Username    string `json:"username,omitempty"`
	UsernameEnv string `json:"username_env,omitempty"`
	Password    string `json:"password,omitempty"`
	PasswordEnv string `json:"password_env,omitempty"`

	// Webhook fields.
	HMACSecret    string `json:"hmac_secret,omitempty"`
	HMACSecretEnv string `json:"hmac_secret_env,omitempty"`

	// TLS options for talking to the firewall management interface.
	CAFile             string `json:"ca_file,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	// AllowHTTP allows plain http:// URLs (for local tests only).
	AllowHTTP bool `json:"allow_http,omitempty"`
}

// LoadFirewallConfig reads and validates a JSON firewall configuration file
// and resolves any *_env secret references using getenv.
func LoadFirewallConfig(path string, getenv func(string) string) (*FirewallConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("firewall config: %v", err)
	}
	var cfg FirewallConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("firewall config: %v", err)
	}
	if err := cfg.Resolve(getenv); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Resolve populates secrets from environment variables and validates every
// field of cfg.
func (c *FirewallConfig) Resolve(getenv func(string) string) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if c.FeedUser == "" {
		if u := strings.TrimSpace(getenv(EnvFeedUser)); u != "" {
			c.FeedUser = u
		} else {
			c.FeedUser = "wafad"
		}
	}
	if c.FeedToken == "" {
		if c.FeedTokenEnv != "" {
			c.FeedToken = strings.TrimSpace(getenv(c.FeedTokenEnv))
		} else {
			c.FeedToken = strings.TrimSpace(getenv(EnvFeedToken))
		}
	}
	if c.MaxBans == 0 {
		if raw := strings.TrimSpace(getenv(EnvMaxBans)); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 || n > MaxAllowedBans {
				return fmt.Errorf("firewall config: %s must be between 1 and %d", EnvMaxBans, MaxAllowedBans)
			}
			c.MaxBans = n
		}
	}
	if _, err := c.Policy(); err != nil {
		return err
	}
	seenName := map[string]bool{}
	for i := range c.Targets {
		t := &c.Targets[i]
		t.Kind = strings.ToLower(strings.TrimSpace(t.Kind))
		t.Name = strings.TrimSpace(t.Name)
		if t.Name == "" {
			t.Name = fmt.Sprintf("%s-%d", t.Kind, i+1)
		}
		if seenName[t.Name] {
			return fmt.Errorf("firewall config: duplicate target name %q", t.Name)
		}
		seenName[t.Name] = true
		if err := t.resolve(getenv); err != nil {
			return fmt.Errorf("firewall target %q: %v", t.Name, err)
		}
	}
	return nil
}

// Policy converts the config's policy fields into a validated BanPolicy.
func (c *FirewallConfig) Policy() (BanPolicy, error) {
	if c.MaxBans < 0 || c.MaxBans > MaxAllowedBans {
		return BanPolicy{}, fmt.Errorf("firewall config: max_bans must be between 1 and %d", MaxAllowedBans)
	}
	p := BanPolicy{
		Threshold:    c.Threshold,
		MaxBans:      c.MaxBans,
		AllowPrivate: c.AllowPrivate,
	}
	if c.Window != "" {
		d, err := time.ParseDuration(c.Window)
		if err != nil || d <= 0 {
			return BanPolicy{}, fmt.Errorf("firewall config: invalid window %q", c.Window)
		}
		p.Window = d
	}
	if c.TTL != "" {
		d, err := time.ParseDuration(c.TTL)
		if err != nil || d <= 0 {
			return BanPolicy{}, fmt.Errorf("firewall config: invalid ttl %q", c.TTL)
		}
		p.TTL = d
	}
	allow, err := ParseAllowlist(c.Allowlist)
	if err != nil {
		return BanPolicy{}, fmt.Errorf("firewall config: %v", err)
	}
	p.Allowlist = allow
	return p.withDefaults(), nil
}

func resolveSecret(direct, envName string, getenv func(string) string) string {
	if direct != "" {
		return direct
	}
	if envName != "" {
		return strings.TrimSpace(getenv(envName))
	}
	return ""
}

func (t *FirewallTarget) resolve(getenv func(string) string) error {
	u, err := url.Parse(strings.TrimSpace(t.URL))
	if err != nil || u.Host == "" {
		return errors.New("valid URL is required")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !t.AllowHTTP {
			return errors.New("URL must use https (set allow_http only for local testing)")
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	t.URL = strings.TrimRight(u.String(), "/")

	switch t.Kind {
	case "fortigate":
		t.Token = resolveSecret(t.Token, t.TokenEnv, getenv)
		if t.Token == "" {
			return errors.New("fortigate requires token or token_env")
		}
	case "opnsense":
		t.APIKey = resolveSecret(t.APIKey, t.APIKeyEnv, getenv)
		t.APISecret = resolveSecret(t.APISecret, t.APISecretEnv, getenv)
		if t.Alias == "" {
			t.Alias = "wafad_blocked"
		}
		if strings.ContainsAny(t.Alias, "/?# \t\r\n") {
			return fmt.Errorf("invalid OPNsense alias name %q", t.Alias)
		}
		if t.APIKey == "" || t.APISecret == "" {
			return errors.New("opnsense requires api_key/api_key_env and api_secret/api_secret_env")
		}
	case "mikrotik":
		t.Username = resolveSecret(t.Username, t.UsernameEnv, getenv)
		t.Password = resolveSecret(t.Password, t.PasswordEnv, getenv)
		if t.List == "" {
			t.List = "wafad_blocked"
		}
		if t.Username == "" || t.Password == "" {
			return errors.New("mikrotik requires username/username_env and password/password_env")
		}
	case "webhook":
		t.Token = resolveSecret(t.Token, t.TokenEnv, getenv)
		t.HMACSecret = resolveSecret(t.HMACSecret, t.HMACSecretEnv, getenv)
	default:
		return fmt.Errorf("unsupported firewall kind %q (want fortigate, opnsense, mikrotik, or webhook)", t.Kind)
	}
	return nil
}

type pushClient struct {
	target FirewallTarget
	http   *http.Client
}

// FirewallDispatcher pushes ban and unban changes asynchronously to configured
// perimeter firewall targets without ever blocking host check-ins.
type FirewallDispatcher struct {
	clients []*pushClient
	ch      chan BanChange
	logf    func(format string, args ...any)
	onPush  func(ch BanChange, target, kind string, err error)
	now     func() time.Time

	closeOnce sync.Once
	done      chan struct{}
}

// NewFirewallDispatcher builds HTTP clients for each configured target and
// starts the background worker loop. Returns nil when targets is empty.
func NewFirewallDispatcher(targets []FirewallTarget, logf func(string, ...any), onPush func(BanChange, string, string, error), now func() time.Time) (*FirewallDispatcher, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	clients := make([]*pushClient, 0, len(targets))
	for _, t := range targets {
		hc, err := buildTargetHTTPClient(t)
		if err != nil {
			return nil, fmt.Errorf("firewall target %q: %v", t.Name, err)
		}
		clients = append(clients, &pushClient{target: t, http: hc})
	}
	if now == nil {
		now = time.Now
	}
	d := &FirewallDispatcher{
		clients: clients,
		ch:      make(chan BanChange, pushQueueSize),
		logf:    logf,
		onPush:  onPush,
		now:     now,
		done:    make(chan struct{}),
	}
	go d.run()
	return d, nil
}

func buildTargetHTTPClient(t FirewallTarget) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: t.InsecureSkipVerify,
	}
	if t.CAFile != "" {
		pemData, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("ca_file holds no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: firewallTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			Proxy:           nil,
			IdleConnTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Enqueue queues a ban or unban change for background firewall delivery.
func (d *FirewallDispatcher) Enqueue(changes ...BanChange) {
	if d == nil {
		return
	}
	for _, ch := range changes {
		select {
		case d.ch <- ch:
		default:
			if d.logf != nil {
				d.logf("firewall push queue full; dropped %s %s", ch.Kind, ch.Entry.IP)
			}
		}
	}
}

// Close flushes queued firewall pushes and stops the worker.
func (d *FirewallDispatcher) Close() {
	if d == nil {
		return
	}
	d.closeOnce.Do(func() { close(d.ch) })
	<-d.done
}

func (d *FirewallDispatcher) run() {
	defer close(d.done)
	for ch := range d.ch {
		d.dispatch(context.Background(), ch)
	}
}

// DispatchSync pushes one change to every target synchronously (used by tests
// and CLI commands watch ban / watch unban).
func (d *FirewallDispatcher) DispatchSync(ctx context.Context, ch BanChange) {
	if d == nil {
		return
	}
	d.dispatch(ctx, ch)
}

func (d *FirewallDispatcher) dispatch(ctx context.Context, ch BanChange) {
	now := d.now()
	var ttl time.Duration
	if ch.Kind == "ban" && ch.Entry.ExpiresAt.After(now) {
		ttl = ch.Entry.ExpiresAt.Sub(now)
	}
	for _, c := range d.clients {
		var err error
		switch c.target.Kind {
		case "fortigate":
			err = pushFortiGate(ctx, c, ch, ttl)
		case "opnsense":
			err = pushOPNsense(ctx, c, ch)
		case "mikrotik":
			err = pushMikroTik(ctx, c, ch, ttl)
		case "webhook":
			err = pushWebhook(ctx, c, ch, ttl, now)
		}
		if d.onPush != nil {
			d.onPush(ch, c.target.Name, c.target.Kind, err)
		}
		if err != nil && d.logf != nil {
			d.logf("firewall %s (%s) %s %s failed: %v", c.target.Name, c.target.Kind, ch.Kind, ch.Entry.IP, err)
		}
	}
}

// pushFortiGate calls FortiOS Monitor API /api/v2/monitor/user/banned/add_users
// (with expiry in seconds) and /api/v2/monitor/user/banned/clear_users.
func pushFortiGate(ctx context.Context, c *pushClient, ch BanChange, ttl time.Duration) error {
	endpoint := "/api/v2/monitor/user/banned/clear_users"
	payload := map[string]any{"ip_addresses": []string{ch.Entry.IP}}
	if ch.Kind == "ban" {
		endpoint = "/api/v2/monitor/user/banned/add_users"
		expiry := int64(ttl.Seconds())
		if expiry <= 0 {
			expiry = int64(DefaultBanTTL.Seconds())
		}
		payload["expiry"] = expiry
	}
	u := c.target.URL + endpoint
	if c.target.VDOM != "" {
		u += "?vdom=" + url.QueryEscape(c.target.VDOM)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.target.Token)
	return doFirewallRequest(c.http, req)
}

// pushOPNsense calls OPNsense's live pf-table API:
// POST /api/firewall/alias_util/add/<alias> and /delete/<alias>.
func pushOPNsense(ctx context.Context, c *pushClient, ch BanChange) error {
	op := "delete"
	if ch.Kind == "ban" {
		op = "add"
	}
	u := fmt.Sprintf("%s/api/firewall/alias_util/%s/%s", c.target.URL, op, url.PathEscape(c.target.Alias))
	body, err := json.Marshal(map[string]string{"address": ch.Entry.IP})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.target.APIKey, c.target.APISecret)
	req.Header.Set("Content-Type", "application/json")
	return doFirewallRequest(c.http, req)
}

// pushMikroTik calls RouterOS v7 REST API:
// PUT /rest/ip/firewall/address-list (or /rest/ipv6/firewall/address-list for IPv6)
// with dynamic timeout on ban, and GET + DELETE on explicit unban/expire.
func pushMikroTik(ctx context.Context, c *pushClient, ch BanChange, ttl time.Duration) error {
	addr, err := netip.ParseAddr(ch.Entry.IP)
	if err != nil {
		return err
	}
	basePath := "/rest/ip/firewall/address-list"
	if addr.Is6() {
		basePath = "/rest/ipv6/firewall/address-list"
	}
	if ch.Kind == "ban" {
		secs := int64(ttl.Seconds())
		if secs <= 0 {
			secs = int64(DefaultBanTTL.Seconds())
		}
		comment := "waf.ad"
		if ch.Entry.Rule != "" {
			comment = "waf.ad:" + ch.Entry.Rule
			if len(comment) > 64 {
				comment = comment[:64]
			}
		}
		body, err := json.Marshal(map[string]string{
			"list":    c.target.List,
			"address": ch.Entry.IP,
			"timeout": fmt.Sprintf("%ds", secs),
			"comment": comment,
		})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.target.URL+basePath, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.SetBasicAuth(c.target.Username, c.target.Password)
		req.Header.Set("Content-Type", "application/json")
		return doFirewallRequest(c.http, req)
	}

	// Unban / expire: look up matching .id(s) for list + address and DELETE them.
	q := url.Values{}
	q.Set("list", c.target.List)
	q.Set("address", ch.Entry.IP)
	lookupURL := c.target.URL + basePath + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, lookupURL, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.target.Username, c.target.Password)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var items []struct {
		ID string `json:".id"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return fmt.Errorf("decode address-list lookup: %v", err)
	}
	for _, it := range items {
		if !validMikroTikID(it.ID) {
			continue
		}
		delReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.target.URL+basePath+"/"+it.ID, nil)
		if err != nil {
			return err
		}
		delReq.SetBasicAuth(c.target.Username, c.target.Password)
		if err := doFirewallRequest(c.http, delReq); err != nil {
			return err
		}
	}
	return nil
}

// validMikroTikID checks that a RouterOS .id is a literal *<hex> identifier
// (e.g. "*3C") so it can be placed directly in the REST DELETE path without
// percent-encoding '*' or allowing path traversal.
func validMikroTikID(id string) bool {
	if len(id) < 2 || len(id) > 32 || id[0] != '*' {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// pushWebhook posts a structured JSON event with optional Bearer token and
// HMAC-SHA256 signature (X-WAFAD-Signature-256: sha256=<hex>).
func pushWebhook(ctx context.Context, c *pushClient, ch BanChange, ttl time.Duration, now time.Time) error {
	eventName := "unban"
	if ch.Kind == "ban" {
		eventName = "ban"
	} else if ch.Kind == "expire" {
		eventName = "expire"
	}
	payload := struct {
		Event      string    `json:"event"`
		IP         string    `json:"ip"`
		Rule       string    `json:"rule,omitempty"`
		Hits       uint64    `json:"hits,omitempty"`
		TTLSeconds int64     `json:"ttl_seconds,omitempty"`
		ExpiresAt  time.Time `json:"expires_at,omitempty"`
		Hosts      []string  `json:"hosts,omitempty"`
		Severe     bool      `json:"severe,omitempty"`
		Manual     bool      `json:"manual,omitempty"`
		At         time.Time `json:"at"`
	}{
		Event:      eventName,
		IP:         ch.Entry.IP,
		Rule:       ch.Entry.Rule,
		Hits:       ch.Entry.Hits,
		TTLSeconds: int64(ttl.Seconds()),
		ExpiresAt:  ch.Entry.ExpiresAt.UTC(),
		Hosts:      ch.Entry.Hosts,
		Severe:     ch.Entry.Severe,
		Manual:     ch.Entry.Manual,
		At:         now.UTC(),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.target.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.target.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.target.Token)
	}
	if c.target.HMACSecret != "" {
		mac := hmac.New(sha256.New, []byte(c.target.HMACSecret))
		mac.Write(body)
		req.Header.Set("X-WAFAD-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	return doFirewallRequest(c.http, req)
}

func doFirewallRequest(client *http.Client, req *http.Request) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxAPIErrorBody))
	msg := strings.TrimSpace(string(snippet))
	if msg == "" {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
}
