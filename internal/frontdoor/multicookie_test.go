package frontdoor

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// twoApplications is the fixture site with a second application under
// /shop: its own login, its own session cookie, its own marked paths.
func twoApplications(p *pack.Pack) {
	p.Site.Allowlists["session-cookie"] = []string{"sid", "shopsid"}
	p.Site.Allowlists["admin:/shop/admin/*"] = []string{"shop-root"}
	p.Site.PathMarks["/shop/login"] = []string{MarkLogin}
	p.Site.PathMarks["/shop/orders"] = []string{MarkSession}
	p.Site.Bindings["/shop/account/{id}"] = "account"
}

func shopLogin(t testing.TB, user, cookie string) []byte {
	return fixture(t, "requests/login-shop.http", "{user}", user, "{cookie}", cookie)
}

func shopSuccess(t testing.TB, sid string) []byte {
	return fixture(t, "responses/login-success-shop.http", "{sid}", sid)
}

// WEA-038: a site served from one port hosts two applications, each with
// its own session cookie. Both cookies get the session rules.
func TestTwoApplicationsTwoCookies(t *testing.T) {
	s := newSite(t, twoApplications)
	// A cookie the front door never saw issued is not a session, under
	// either name.
	want(t, s.do(srcA, get("/shop/orders", "Cookie: shopsid=never-issued")), 403)
	want(t, s.do(srcA, get("/export", "Cookie: sid=never-issued; shopsid=never-issued")), 403)

	// One browser logs in to the first application as alice, then, already
	// carrying that cookie, to the second as bob.
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)
	s.web.route("/shop/login", shopSuccess(t, "shop-bob-1"))
	want(t, s.do(srcA, shopLogin(t, "bob", "sid=sid-alice-1")), 302)
	if s.count(RuleSessionFixed) != 0 {
		t.Fatal("a login that issued a new cookie of its own was called a fixed session")
	}

	first, second := "Cookie: sid=sid-alice-1", "Cookie: shopsid=shop-bob-1"
	both := "Cookie: theme=dark; sid=sid-alice-1; shopsid=shop-bob-1"
	swapped := "Cookie: shopsid=shop-bob-1; sid=sid-alice-1"

	// Each cookie alone is a session, with the account its login recorded.
	want(t, s.do(srcA, get("/export", first)), 200)
	want(t, s.do(srcA, get("/shop/orders", second)), 200)
	want(t, s.do(srcA, get("/account/alice", first)), 200)
	want(t, s.do(srcA, get("/shop/account/bob", second)), 200)
	want(t, s.do(srcA, get("/shop/account/alice", second)), 403)
	want(t, s.do(srcA, get("/account/bob", first)), 403)
	// The value captured at the second application's login.
	want(t, s.do(srcA, get("/users/7202/orders", second)), 200)
	want(t, s.do(srcA, get("/users/4101/orders", second)), 403)

	// A browser sends both cookies with every request. Path rules apply
	// whichever named cookie the request carries, in either order.
	for _, cookie := range []string{both, swapped} {
		want(t, s.do(srcA, get("/export", cookie)), 200)
		want(t, s.do(srcA, get("/shop/orders", cookie)), 200)
		want(t, s.do(srcA, get("/account/alice", cookie)), 200)
		want(t, s.do(srcA, get("/shop/account/bob", cookie)), 200)
		want(t, s.do(srcA, get("/account/mallory", cookie)), 403)
		want(t, s.do(srcA, get("/shop/account/mallory", cookie)), 403)
	}
	// A cookie that is not a session does not hide the one that is.
	want(t, s.do(srcA, get("/shop/orders", "Cookie: sid=stale; shopsid=shop-bob-1")), 200)

	// The table is per cookie name: one application's value under the
	// other application's name is not a session.
	want(t, s.do(srcA, get("/export", "Cookie: sid=shop-bob-1")), 403)
	want(t, s.do(srcA, get("/shop/orders", "Cookie: shopsid=sid-alice-1")), 403)

	// The second cookie from a second source is alert_only, as the first is.
	if s.count(RuleSessionSource) != 0 {
		t.Fatal("session.second-source raised with one source")
	}
	want(t, s.do(srcB, get("/shop/orders", second)), 200)
	if ev, ok := s.event(RuleSessionSource); !ok || ev.Source != mustAddr(srcB) || s.count(RuleSessionSource) != 1 {
		t.Fatalf("session.second-source = %+v, %v", ev, ok)
	}

	// The admin rule of the second application reads its cookie.
	s.web.route("/shop/login", shopSuccess(t, "shop-root-1"))
	want(t, s.do(srcC, shopLogin(t, "shop-root", "")), 302)
	want(t, s.do(srcC, get("/shop/admin/users", "Cookie: shopsid=shop-root-1")), 200)
	want(t, s.do(srcA, get("/shop/admin/users", both)), 403)
}

// Fixation is judged per cookie name.
func TestFixationPerCookieName(t *testing.T) {
	s := newSite(t, twoApplications)
	// The second application's login sets its cookie to a value the request
	// carried under the first application's name: not the same cookie.
	s.web.route("/shop/login", shopSuccess(t, "value-1"))
	want(t, s.do(srcA, shopLogin(t, "bob", "sid=value-1")), 302)
	if s.count(RuleSessionFixed) != 0 {
		t.Fatal("a value carried under another cookie name was called a fixed session")
	}
	// It sets its own cookie to the value the request carried under it.
	s.web.route("/shop/login", shopSuccess(t, "value-2"))
	want(t, s.do(srcA, shopLogin(t, "bob", "sid=value-1; shopsid=value-2")), 302)
	if ev, ok := s.event(RuleSessionFixed); !ok || s.count(RuleSessionFixed) != 1 {
		t.Fatalf("session.fixation = %+v, %v", ev, ok)
	}
	want(t, s.do(srcA, get("/shop/account/bob", "Cookie: shopsid=value-2")), 200)
}

// A login that sets no cookie leaves the request's cookies in place. With
// another application's session also in the request, the session kept is
// the cookie that was not a session before.
func TestLoginKeepsTheCarriedCookie(t *testing.T) {
	s := newSite(t, twoApplications)
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)

	// The shop set its cookie before the login, and the login leaves it.
	for _, v := range []string{"before-login", "before-login-2"} {
		s.web.route("/shop/", canned("200 OK", "shop", "Content-Type: text/plain", "Set-Cookie: shopsid="+v+"; Path=/"))
		want(t, s.do(srcA, get("/shop/")), 200)
	}
	s.web.route("/shop/login", fixture(t, "responses/login-success-same-cookie.http"))
	want(t, s.do(srcA, shopLogin(t, "erin", "sid=sid-alice-1; shopsid=before-login")), 302)
	if _, ok := s.event(RuleSessionFixed); !ok {
		t.Fatal("a cookie unchanged across login raised no session.fixation")
	}
	want(t, s.do(srcA, get("/shop/account/erin", "Cookie: shopsid=before-login")), 200)
	// The first application's session is still alice's.
	want(t, s.do(srcA, get("/account/alice", "Cookie: sid=sid-alice-1")), 200)
	want(t, s.do(srcA, get("/account/erin", "Cookie: sid=sid-alice-1")), 403)

	// With one cookie it is as before: that cookie is the session.
	want(t, s.do(srcB, shopLogin(t, "frank", "shopsid=before-login-2")), 302)
	want(t, s.do(srcB, get("/shop/account/frank", "Cookie: shopsid=before-login-2")), 200)

	// A value the web server never set is not made a session by a login
	// that sets no cookie: the client cannot choose its own session.
	want(t, s.do(srcC, shopLogin(t, "grace", "shopsid=chosen-by-client")), 302)
	want(t, s.do(srcC, get("/shop/orders", "Cookie: shopsid=chosen-by-client")), 403)
	want(t, s.do(srcC, get("/shop/account/grace", "Cookie: shopsid=chosen-by-client")), 403)
}

// What the web server set survives a restart, as hashes.
func TestIssuedCookiesSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	state := func(o *Options) { o.StateDir = dir }
	s := newSite(t, twoApplications, state)
	s.web.route("/shop/", canned("200 OK", "shop", "Content-Type: text/plain", "Set-Cookie: shopsid=set-before-restart; Path=/"))
	want(t, s.do(srcA, get("/shop/")), 200)
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}
	if saved, _ := os.ReadFile(filepath.Join(dir, stateFile)); strings.Contains(string(saved), "set-before-restart") {
		t.Fatal("the state file holds a cookie value")
	}
	r := newSite(t, twoApplications, state)
	r.web.route("/shop/login", fixture(t, "responses/login-success-same-cookie.http"))
	want(t, r.do(srcA, shopLogin(t, "erin", "shopsid=set-before-restart")), 302)
	want(t, r.do(srcA, get("/shop/account/erin", "Cookie: shopsid=set-before-restart")), 200)
}

// Both cookies' sessions survive a restart, by name.
func TestTwoCookiesSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	state := func(o *Options) { o.StateDir = dir }
	s := newSite(t, twoApplications, state)
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)
	s.web.route("/shop/login", shopSuccess(t, "shop-bob-1"))
	want(t, s.do(srcA, shopLogin(t, "bob", "")), 302)
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sid-alice-1", "shop-bob-1", "shopsid"} {
		if strings.Contains(string(saved), secret) {
			t.Fatalf("the state file holds %q", secret)
		}
	}
	r := newSite(t, twoApplications, state)
	want(t, r.do(srcA, get("/account/alice", "Cookie: sid=sid-alice-1")), 200)
	want(t, r.do(srcA, get("/shop/account/bob", "Cookie: shopsid=shop-bob-1")), 200)
	want(t, r.do(srcA, get("/shop/orders", "Cookie: shopsid=sid-alice-1")), 403)
}

// A state file written when one cookie was tracked holds hashes of the
// value alone. Those sessions are still sessions of the pack's first
// cookie, and of no other.
func TestOlderStateFileKeepsItsSessions(t *testing.T) {
	dir := t.TempDir()
	state := func(o *Options) { o.StateDir = dir }
	s := newSite(t, nil, state)
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}
	// Rewrite the entry as the older front door wrote it.
	st, err := loadState(dir)
	if err != nil || len(st.Sessions) != 1 || !st.Sessions[0].Named {
		t.Fatalf("state = %+v, %v", st, err)
	}
	key, _ := hex.DecodeString(st.Key)
	old := keyed(key, "session", "sid-alice-1")
	st.Sessions[0].Hash, st.Sessions[0].Named = hex.EncodeToString(old[:]), false
	if err := writeState(dir, st); err != nil {
		t.Fatal(err)
	}

	r := newSite(t, twoApplications, state)
	want(t, r.do(srcA, get("/shop/orders", "Cookie: shopsid=sid-alice-1")), 403)
	want(t, r.do(srcA, get("/account/alice", "Cookie: sid=sid-alice-1")), 200)
	want(t, r.do(srcA, get("/shop/orders", "Cookie: shopsid=sid-alice-1")), 403)
	if err := r.srv.Close(); err != nil {
		t.Fatal(err)
	}
	// Once used, the entry is saved under its name.
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	var again savedState
	if err := json.Unmarshal(data, &again); err != nil || len(again.Sessions) != 1 || !again.Sessions[0].Named {
		t.Fatalf("state after use = %+v, %v", again.Sessions, err)
	}
	q := newSite(t, twoApplications, state)
	want(t, q.do(srcA, get("/account/alice", "Cookie: sid=sid-alice-1")), 200)
}

// The pack may name at most maxSessionCookies cookies.
func TestSessionCookieBound(t *testing.T) {
	names := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("app%d-session", i)
		}
		return out
	}
	p := fixturePack(t)
	p.Site.Allowlists["session-cookie"] = names(maxSessionCookies)
	cfg, err := FromPack(p)
	if err != nil || len(cfg.SessionCookies) != maxSessionCookies {
		t.Fatalf("%d cookies: %v", maxSessionCookies, err)
	}
	p.Site.Allowlists["session-cookie"] = names(maxSessionCookies + 1)
	if _, err := FromPack(p); err == nil {
		t.Fatalf("%d cookies were accepted", maxSessionCookies+1)
	}
	p.Site.Allowlists["session-cookie"] = []string{"sid", "", "sid", "shopsid"}
	if cfg, err = FromPack(p); err != nil || len(cfg.SessionCookies) != 2 {
		t.Fatalf("cookies = %v, %v", cfg.SessionCookies, err)
	}
	// The last tracked cookie gets the session rules like the first.
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["session-cookie"] = append(names(maxSessionCookies-1), "shopsid")
		p.Site.PathMarks["/shop/login"] = []string{MarkLogin}
	})
	s.web.route("/shop/login", shopSuccess(t, "shop-bob-1"))
	want(t, s.do(srcA, shopLogin(t, "bob", "")), 302)
	want(t, s.do(srcA, get("/export", "Cookie: shopsid=shop-bob-1")), 200)
	want(t, s.do(srcA, get("/export", "Cookie: app0-session=shop-bob-1")), 403)
}
