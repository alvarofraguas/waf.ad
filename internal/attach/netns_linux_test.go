//go:build linux

package attach

// The Linux attachment in a network namespace (SPEC.md section 17, ticket 7).
//
// Two namespaces joined by one veth pair stand for the host and a remote
// client. The fixture web server, the front-door stand-in, and the agent's
// rules all live in the host namespace, which is deleted when the test ends.
// Nothing outside the two namespaces is contacted or changed.
//
// The test needs root, ip, and nft. Without them it is skipped and says so.
// Set WEA_NETNS=require to make a skip a failure.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
)

const (
	envInner  = "WEA_ATTACH_NETNS_INNER"
	envClient = "WEA_ATTACH_NETNS_CLIENT"
	envPeer   = "WEA_ATTACH_NETNS_PEER"

	hostIP   = "10.77.0.1"
	clientIP = "10.77.0.2"
	hostIP6  = "fd77::1"
	clientI6 = "fd77::2"
	webPort  = 80
	sidePort = 8081
	doorPort = 18443
)

func TestMain(m *testing.M) {
	if target := os.Getenv(envClient); target != "" {
		os.Exit(clientMain(target))
	}
	os.Exit(m.Run())
}

// clientMain is the remote client: one request, the body on standard output.
func clientMain(target string) int {
	c, err := net.DialTimeout("tcp", target, 1500*time.Millisecond)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n")
	raw, err := io.ReadAll(c)
	if err != nil || !strings.Contains(string(raw), "\r\n\r\n") {
		fmt.Fprintln(os.Stderr, "bad reply:", err)
		return 3
	}
	fmt.Print(string(raw)[strings.Index(string(raw), "\r\n\r\n")+4:])
	return 0
}

func sh(t *testing.T, argv ...string) {
	t.Helper()
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(argv, " "), err, out)
	}
}

func skipOrFail(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("WEA_NETNS") == "require" {
		t.Fatalf("network namespace test cannot run: %s", why)
	}
	t.Skipf("network namespace test not run: %s", why)
}

func TestNetns(t *testing.T) {
	if os.Getenv(envInner) != "" {
		inner(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFail(t, "needs root")
	}
	for _, tool := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			skipOrFail(t, "needs "+tool)
		}
	}
	host := fmt.Sprintf("wea-h-%d", os.Getpid())
	peer := fmt.Sprintf("wea-c-%d", os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", host).CombinedOutput(); err != nil {
		skipOrFail(t, fmt.Sprintf("cannot create a namespace: %v: %s", err, out))
	}
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", host).Run()
		exec.Command("ip", "netns", "del", peer).Run()
	})
	sh(t, "ip", "netns", "add", peer)
	sh(t, "ip", "-n", host, "link", "add", "veth-h", "type", "veth", "peer", "name", "veth-c", "netns", peer)
	for _, x := range [][]string{
		{host, "lo", ""}, {peer, "lo", ""},
		{host, "veth-h", hostIP + "/24", hostIP6 + "/64"}, {peer, "veth-c", clientIP + "/24", clientI6 + "/64"},
	} {
		for _, a := range x[2:] {
			if a == "" {
				continue
			}
			args := []string{"ip", "-n", x[0], "addr", "add", a, "dev", x[1]}
			if strings.Contains(a, ":") {
				args = append(args, "nodad")
			}
			sh(t, args...)
		}
		sh(t, "ip", "-n", x[0], "link", "set", x[1], "up")
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", host, self, "-test.run", "^TestNetns$", "-test.v", "-test.timeout", "120s")
	cmd.Env = append(os.Environ(), envInner+"=1", envPeer+"="+peer)
	out, err := cmd.CombinedOutput()
	t.Logf("inside the host namespace:\n%s", out)
	if err != nil {
		t.Fatalf("namespace run failed: %v", err)
	}
}

// door is the front-door stand-in. It accepts redirected connections on the
// transparent loopback listener, dials the web server with the client's
// address as the source, and copies bytes. It uses the package's own Listen
// and Dialer, which are what the product front door is given.
type door struct {
	l      net.Listener
	n      atomic.Int64
	mu     sync.Mutex
	local  string
	remote string
}

func startDoor(t *testing.T, addr netip.AddrPort, up Upstream) *door {
	t.Helper()
	l, err := Listen(context.Background(), addr)
	if err != nil {
		t.Fatalf("front door listen: %v", err)
	}
	d := &door{l: l}
	dial := up.Dialer(2 * time.Second)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			d.n.Add(1)
			d.mu.Lock()
			d.local, d.remote = c.LocalAddr().String(), c.RemoteAddr().String()
			d.mu.Unlock()
			go func() {
				defer c.Close()
				peer, _ := netip.ParseAddrPort(c.RemoteAddr().String())
				b, err := dial(peer)
				if err != nil {
					return
				}
				defer b.Close()
				go io.Copy(b, c)
				io.Copy(c, b)
			}()
		}
	}()
	return d
}

func (d *door) stop() { d.l.Close() }

func (d *door) alive() bool {
	c, err := net.DialTimeout("tcp", d.l.Addr().String(), 200*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func webServer(t *testing.T, port int, name string) {
	t.Helper()
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, "%s saw %s", name, host)
	})}
	srv.SetKeepAlivesEnabled(false)
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

// fromClient makes one request from the client namespace.
func fromClient(target string) (string, error) {
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", os.Getenv(envPeer), self)
	cmd.Env = append(os.Environ(), envClient+"="+target)
	out, err := cmd.Output()
	return string(out), err
}

func fromHost(target string) (string, error) {
	resp, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Get("http://" + target + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func tableLoaded() bool {
	return exec.Command("nft", "list", "table", "inet", Table).Run() == nil
}

func bypassLoaded() bool {
	return exec.Command("nft", "list", "table", "inet", BypassTable).Run() == nil
}

func eventually(t *testing.T, within time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < within {
		if ok() {
			return time.Since(start)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not within %v: %s", within, what)
	return 0
}

func inner(t *testing.T) {
	site4 := hostIP + ":80"
	site6 := "[" + hostIP6 + "]:80"
	doorAddr := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", doorPort))
	up := Upstream{V4: netip.MustParseAddrPort("127.0.0.1:80"), V6: netip.MustParseAddrPort("[::1]:80")}
	plan := LinuxPlan{Sites: []LinuxSite{{Port: webPort, FrontDoorPort: doorPort}}, IPv6: true}
	lin := &Linux{Plan: plan, Runner: Exec{}}
	ctx := context.Background()

	webServer(t, webPort, "site")
	webServer(t, sidePort, "side")

	rulesBefore, _ := exec.Command("ip", "rule", "list").Output()
	rules6Before, _ := exec.Command("ip", "-6", "rule", "list").Output()

	want := "site saw " + clientIP

	t.Run("before attachment the web server answers on its own port", func(t *testing.T) {
		got, err := fromClient(site4)
		if err != nil || got != want {
			t.Fatalf("got %q, %v", got, err)
		}
	})

	d := startDoor(t, doorAddr, up)
	d6 := startDoor(t, netip.MustParseAddrPort(fmt.Sprintf("[::1]:%d", doorPort)), up)
	defer func() { d.stop(); d6.stop() }()
	if err := lin.Attach(ctx); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if err := lin.Attach(ctx); err != nil {
		t.Fatalf("attach twice: %v", err)
	}

	t.Run("redirect rule hands the web port to the front door", func(t *testing.T) {
		before := d.n.Load()
		got, err := fromClient(site4)
		if err != nil {
			t.Fatalf("request through the front door: %v", err)
		}
		if d.n.Load() != before+1 {
			t.Fatalf("front door accepted %d connections, want 1", d.n.Load()-before)
		}
		d.mu.Lock()
		local, remote := d.local, d.remote
		d.mu.Unlock()
		if local != site4 {
			t.Errorf("front door local address %q, want the address the client asked for, %q", local, site4)
		}
		if !strings.HasPrefix(remote, clientIP+":") {
			t.Errorf("front door peer %q, want the client %s", remote, clientIP)
		}
		t.Run("the web server sees the client source address", func(t *testing.T) {
			if got != want {
				t.Fatalf("web server reported %q, want %q; loopback here is a failed spike", got, want)
			}
		})
	})

	t.Run("IPv6 uses the same rule", func(t *testing.T) {
		before := d6.n.Load()
		got, err := fromClient(site6)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if d6.n.Load() != before+1 {
			t.Fatalf("front door accepted %d connections, want 1", d6.n.Load()-before)
		}
		if got != "site saw "+clientI6 {
			t.Fatalf("web server reported %q, want the client %s", got, clientI6)
		}
	})

	t.Run("a port that is not the web port is not redirected", func(t *testing.T) {
		before := d.n.Load()
		got, err := fromClient(fmt.Sprintf("%s:%d", hostIP, sidePort))
		if err != nil || got != "side saw "+clientIP {
			t.Fatalf("got %q, %v", got, err)
		}
		if d.n.Load() != before {
			t.Fatal("the front door received a connection for another port")
		}
	})

	t.Run("connections that start on the host are not redirected", func(t *testing.T) {
		before := d.n.Load()
		for target, seen := range map[string]string{"127.0.0.1:80": "127.0.0.1", site4: hostIP} {
			got, err := fromHost(target)
			if err != nil || got != "site saw "+seen {
				t.Fatalf("%s: got %q, %v", target, got, err)
			}
		}
		if d.n.Load() != before {
			t.Fatal("the front door received a host-originated connection")
		}
	})

	t.Run("attaching twice leaves one set of routing rules", func(t *testing.T) {
		out, _ := exec.Command("ip", "rule", "list").Output()
		if n := strings.Count(string(out), fmt.Sprintf("lookup %d", RouteTable)); n != 2 {
			t.Fatalf("%d routing rules name the agent's table, want 2:\n%s", n, out)
		}
	})

	// Bypass, fail open. The window and the probe interval are short so the
	// test is quick; the product values are BypassTime and ProbeInterval and
	// the logic does not depend on them. Down is three missed probes.
	const window = 400 * time.Millisecond
	const interval = window / 8
	book := cases.NewBook()
	var mu sync.Mutex
	var notices []Notice
	opened := 0
	sup := &Supervisor{Redirect: lin, Window: window, Interval: interval, Notify: func(n Notice) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, n)
		if n.FirstBypass {
			_, created, err := book.OpenOnce(cases.Spec{
				Key: "front-door-bypassed", Rule: "attach.bypass", Unit: "frontdoor",
				Action: cases.AlertOnly, State: cases.NeedsHelp, Reason: "front door stopped; host bypassed",
			}, n.At)
			if err != nil {
				t.Errorf("open case: %v", err)
			}
			if created {
				opened++
			}
		}
	}}
	var cur atomic.Pointer[door]
	cur.Store(d)
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		sup.Run(sctx, func(context.Context) bool { return cur.Load().alive() })
	}()
	stopSup := func() { cancel(); <-done }
	defer stopSup()

	t.Run("fail open: a stopped front door is bypassed within the bypass time", func(t *testing.T) {
		d.stop()
		took := eventually(t, window, "redirect removed", func() bool { return !tableLoaded() })
		t.Logf("redirect removed %v after the front door stopped (three probes %v apart)", took, interval)
		if !bypassLoaded() {
			t.Fatal("the host is bypassed without the per-source limit table")
		}
		got, err := fromClient(site4)
		if err != nil || got != want {
			t.Fatalf("web server not reachable directly: %q, %v", got, err)
		}
		eventually(t, window, "host marked bypassed", func() bool { return sup.State() == Bypassed })
		mu.Lock()
		defer mu.Unlock()
		if opened != 1 || len(book.List()) != 1 || book.List()[0].State != cases.NeedsHelp {
			t.Fatalf("want one needs_help case, opened %d, book %+v", opened, book.List())
		}
	})

	t.Run("the redirect returns only after the front door stayed up for the bypass time", func(t *testing.T) {
		d = startDoor(t, doorAddr, up)
		cur.Store(d)
		back := time.Now()
		time.Sleep(window / 2)
		if tableLoaded() {
			t.Fatalf("redirect returned %v after restart, before the window %v", time.Since(back), window)
		}
		eventually(t, 3*window, "redirect back", tableLoaded)
		if since := time.Since(back); since < window {
			t.Fatalf("redirect returned after %v, before the window %v", since, window)
		}
		before := d.n.Load()
		got, err := fromClient(site4)
		// The supervisor's own probes also reach the listener, directly on
		// loopback; only a rise is asserted.
		if err != nil || got != want || d.n.Load() == before {
			t.Fatalf("not filtering again: %q, %v", got, err)
		}
		if sup.State() != Filtering {
			t.Fatalf("state %q", sup.State())
		}
		if bypassLoaded() {
			t.Fatal("the limit table stayed after the redirect returned")
		}
	})

	t.Run("a further failure doubles the wait and the redirect still returns by itself", func(t *testing.T) {
		time.Sleep(2 * window) // past probation: this is a first failure again
		d.stop()
		eventually(t, window, "redirect removed", func() bool { return !tableLoaded() })
		d = startDoor(t, doorAddr, up)
		cur.Store(d)
		eventually(t, window, "restart seen", func() bool { return sup.State() == Bypassed && d.n.Load() > 0 })
		d.stop() // a further failure before the window has passed
		eventually(t, window, "wait doubled", func() bool { return sup.ReturnAfter() == 2*window })
		d = startDoor(t, doorAddr, up)
		cur.Store(d)
		back := time.Now()
		time.Sleep(window + window/4)
		if tableLoaded() {
			t.Fatalf("redirect returned %v after restart, before the doubled wait %v", time.Since(back), 2*window)
		}
		got, err := fromClient(site4)
		if err != nil || got != want {
			t.Fatalf("bypassed site not reachable: %q, %v", got, err)
		}
		// No button: it returns by itself.
		eventually(t, 4*window, "redirect back without an operator", tableLoaded)
		if since := time.Since(back); since < 2*window-interval {
			t.Fatalf("redirect returned after %v, before the doubled wait %v", since, 2*window)
		}
		if sup.State() != Filtering || bypassLoaded() {
			t.Fatalf("state %q, limit table loaded %v", sup.State(), bypassLoaded())
		}
	})

	t.Run("the operator button forces the return", func(t *testing.T) {
		d.stop() // inside the probation: the wait is now four windows
		eventually(t, window, "redirect removed", func() bool { return !tableLoaded() })
		if err := sup.OperatorReturn(ctx, time.Now()); err == nil {
			t.Fatal("the button put the redirect in front of a front door that is down")
		}
		d = startDoor(t, doorAddr, up)
		cur.Store(d)
		eventually(t, window, "restart seen", func() bool { return d.n.Load() > 0 })
		time.Sleep(interval)
		if err := sup.OperatorReturn(ctx, time.Now()); err != nil {
			t.Fatalf("operator button: %v", err)
		}
		if !tableLoaded() || bypassLoaded() || sup.State() != Filtering {
			t.Fatal("operator button did not put the host back")
		}
		mu.Lock()
		defer mu.Unlock()
		if len(book.List()) != 1 {
			t.Fatalf("want still one case, have %d", len(book.List()))
		}
	})

	stopSup()

	t.Run("while bypassed the kernel limits new connections per source", func(t *testing.T) {
		// One new connection a second from one source. A SYN over the
		// limit is dropped and the client's retry, a second later, gets
		// through: three connections in a row take two retries.
		slow := &Linux{Plan: LinuxPlan{Sites: []LinuxSite{{Port: webPort, FrontDoorPort: doorPort}}, IPv6: true,
			Limit: BypassLimit{Rate: 1, Burst: 1}}, Runner: Exec{}}
		if err := slow.Remove(ctx); err != nil {
			t.Fatal(err)
		}
		if tableLoaded() || !bypassLoaded() {
			t.Fatal("the bypass did not swap the tables")
		}
		start := time.Now()
		for i := 0; i < 3; i++ {
			if got, err := fromClient(site4); err != nil || got != want {
				t.Fatalf("connection %d: %q, %v", i, got, err)
			}
		}
		if took := time.Since(start); took < 1500*time.Millisecond {
			t.Fatalf("three connections from one source took %v: nothing was limited", took)
		}
		set, _ := exec.Command("nft", "list", "set", "inet", BypassTable, "sources4").Output()
		if !strings.Contains(string(set), clientIP) {
			t.Fatalf("the meter has no entry for the client:\n%s", set)
		}
		// Connections that start on the host are not counted.
		start = time.Now()
		for i := 0; i < 5; i++ {
			if got, err := fromHost("127.0.0.1:80"); err != nil || got != "site saw 127.0.0.1" {
				t.Fatalf("from the host: %q, %v", got, err)
			}
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("connections from the host were limited: %v", took)
		}
		if err := lin.Restore(ctx); err != nil {
			t.Fatal(err)
		}
		if !tableLoaded() || bypassLoaded() {
			t.Fatal("the return did not swap the tables back")
		}
	})

	t.Run("fail closed: the rule stays and the port stays closed", func(t *testing.T) {
		closed := &Linux{Plan: LinuxPlan{Sites: []LinuxSite{{Port: webPort, FrontDoorPort: doorPort, FailClosed: true}}, IPv6: true}, Runner: Exec{}}
		if err := closed.Attach(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := fromClient(site4); err != nil || got != want {
			t.Fatalf("with the front door up: %q, %v", got, err)
		}
		fc := &Supervisor{Redirect: closed, FailClosed: true, Window: window}
		d.stop()
		d6.stop()
		for i := 0; i < MissLimit+2; i++ {
			fc.Observe(ctx, false, time.Now())
		}
		time.Sleep(window)
		fc.Observe(ctx, false, time.Now())
		if !tableLoaded() || bypassLoaded() || fc.State() != Filtering {
			t.Fatal("fail closed removed the rule")
		}
		if got, err := fromClient(site4); err == nil {
			t.Fatalf("the port answered %q while the front door was down", got)
		}
		if got, err := fromClient(site6); err == nil {
			t.Fatalf("the IPv6 port answered %q while the front door was down", got)
		}
		d = startDoor(t, doorAddr, up)
		if got, err := fromClient(site4); err != nil || got != want {
			t.Fatalf("after restart: %q, %v", got, err)
		}
	})

	t.Run("removal puts the web server back on its own port", func(t *testing.T) {
		if err := lin.Detach(ctx); err != nil {
			t.Fatal(err)
		}
		if err := lin.Detach(ctx); err != nil {
			t.Fatalf("detach twice: %v", err)
		}
		if tableLoaded() || bypassLoaded() {
			t.Fatal("a table is still loaded")
		}
		after, _ := exec.Command("ip", "rule", "list").Output()
		after6, _ := exec.Command("ip", "-6", "rule", "list").Output()
		if string(after) != string(rulesBefore) || string(after6) != string(rules6Before) {
			t.Fatalf("routing rules differ after removal:\n%s\n%s", after, after6)
		}
		for _, fam := range []string{"-4", "-6"} {
			if out, _ := exec.Command("ip", fam, "route", "show", "table", fmt.Sprint(RouteTable)).Output(); strings.TrimSpace(string(out)) != "" {
				t.Fatalf("routing table not empty: %s", out)
			}
		}
		before := d.n.Load()
		got, err := fromClient(site4)
		if err != nil || got != want || d.n.Load() != before {
			t.Fatalf("after removal: %q, %v, front door connections %d", got, err, d.n.Load()-before)
		}
	})
}
