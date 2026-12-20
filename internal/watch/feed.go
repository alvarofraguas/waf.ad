package watch

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// FeedHandler returns an authenticated HTTP handler serving the active
// perimeter ban list in formats natively consumed by enterprise and open-source
// firewalls:
//
//   - GET /v1/feed/ips.txt   plain-text IPv4 + IPv6 (one per line)
//   - GET /v1/feed/ipv4.txt  plain-text IPv4 only
//   - GET /v1/feed/ipv6.txt  plain-text IPv6 only
//   - GET /v1/feed/bans.json structured JSON with rule, hits, hosts, expiry
//
// Authentication accepts either HTTP Basic Auth (username feedUser, password
// feedToken — supported natively by FortiGate Threat Feeds, Palo Alto EDL,
// OPNsense/pfSense URL Tables, Sophos, Cisco FTD, and MikroTik /tool fetch)
// or Authorization: Bearer <feedToken>.
//
// Fail-closed: if feedToken is empty, all routes return 404 Not Found.
func (w *Watcher) FeedHandler(feedUser, feedToken string) http.Handler {
	mux := http.NewServeMux()
	if feedToken == "" {
		return mux
	}
	if feedUser == "" {
		feedUser = "wafad"
	}
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			if !checkFeedAuth(r, feedUser, feedToken) {
				rw.Header().Set("WWW-Authenticate", `Basic realm="wafad-feed"`)
				rw.Header().Set("Cache-Control", "no-store")
				http.Error(rw, "unauthorized", http.StatusUnauthorized)
				return
			}
			next(rw, r)
		}
	}
	mux.HandleFunc("GET /v1/feed/ips.txt", auth(func(rw http.ResponseWriter, r *http.Request) {
		w.serveIPFeed(rw, r, 0)
	}))
	mux.HandleFunc("GET /v1/feed/ipv4.txt", auth(func(rw http.ResponseWriter, r *http.Request) {
		w.serveIPFeed(rw, r, 4)
	}))
	mux.HandleFunc("GET /v1/feed/ipv6.txt", auth(func(rw http.ResponseWriter, r *http.Request) {
		w.serveIPFeed(rw, r, 6)
	}))
	mux.HandleFunc("GET /v1/feed/bans.json", auth(w.serveBansJSON))
	return mux
}

func checkFeedAuth(r *http.Request, wantUser, wantToken string) bool {
	if wantToken == "" {
		return false
	}
	if user, pass, ok := r.BasicAuth(); ok {
		userOK := subtle.ConstantTimeCompare([]byte(user), []byte(wantUser)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(wantToken)) == 1
		return userOK && passOK
	}
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		got := strings.TrimPrefix(authz, "Bearer ")
		return subtle.ConstantTimeCompare([]byte(got), []byte(wantToken)) == 1
	}
	return false
}

func (w *Watcher) serveIPFeed(rw http.ResponseWriter, r *http.Request, family int) {
	var bans []BanEntry
	if w.Bans != nil {
		bans = w.Bans.Active(w.now())
	}
	var sb strings.Builder
	for _, b := range bans {
		if family != 0 {
			addr, err := netip.ParseAddr(b.IP)
			if err != nil {
				continue
			}
			if family == 4 && !addr.Is4() {
				continue
			}
			if family == 6 && !addr.Is6() {
				continue
			}
		}
		sb.WriteString(b.IP)
		sb.WriteByte('\n')
	}
	body := []byte(sb.String())
	sum := sha256.Sum256(body)
	etag := `"sha256-` + hex.EncodeToString(sum[:16]) + `"`

	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("ETag", etag)
	if matchETag(r.Header.Get("If-None-Match"), etag) {
		rw.WriteHeader(http.StatusNotModified)
		return
	}
	rw.WriteHeader(http.StatusOK)
	rw.Write(body)
}

func (w *Watcher) serveBansJSON(rw http.ResponseWriter, r *http.Request) {
	now := w.now().UTC()
	var bans []BanEntry
	if w.Bans != nil {
		bans = w.Bans.Active(now)
	}
	if bans == nil {
		bans = []BanEntry{}
	}
	body, err := json.MarshalIndent(struct {
		GeneratedAt string     `json:"generated_at"`
		Count       int        `json:"count"`
		Bans        []BanEntry `json:"bans"`
	}{
		GeneratedAt: now.Format("2006-01-02T15:04:05Z"),
		Count:       len(bans),
		Bans:        bans,
	}, "", "  ")
	if err != nil {
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	body = append(body, '\n')
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(http.StatusOK)
	rw.Write(body)
}

func matchETag(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		if strings.TrimSpace(part) == etag || strings.TrimSpace(part) == "*" {
			return true
		}
	}
	return false
}

// PrintBans writes the active perimeter bans table to out.
func PrintBans(out io.Writer, bans []BanEntry, now time.Time) {
	if len(bans) == 0 {
		fmt.Fprintln(out, "no active perimeter bans")
		return
	}
	fmt.Fprintf(out, "%-40s  %-10s  %-6s  %-28s  %s\n", "IP", "EXPIRES", "HITS", "RULE", "HOSTS")
	for _, b := range bans {
		rem := b.ExpiresAt.Sub(now).Round(time.Second)
		if rem < 0 {
			rem = 0
		}
		hosts := strings.Join(b.Hosts, ",")
		if hosts == "" && b.Manual {
			hosts = "(manual)"
		}
		fmt.Fprintf(out, "%-40s  %-10s  %-6d  %-28s  %s\n", b.IP, rem, b.Hits, b.Rule, hosts)
	}
}
