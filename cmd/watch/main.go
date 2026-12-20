// Command watch is the fleet watcher of SPEC.md section 13.1. Each host's
// notifier sends it a heartbeat every minute over mutual TLS. The watcher
// marks a host silent after three missed heartbeats, alerts through its own
// bot, and prints the roster.
//
//	watch init   -dir /var/lib/wea-watch -name watch.internal
//	watch token  -dir /var/lib/wea-watch -host web-01
//	watch serve  -dir /var/lib/wea-watch -listen 10.0.0.6:8444 [-firewall firewall.json] [-feed-listen 10.0.0.6:8445] [-event-log]
//	watch hosts  -dir /var/lib/wea-watch
//	watch bans   -dir /var/lib/wea-watch
//	watch ban    -dir /var/lib/wea-watch -ip 203.0.113.9 [-ttl 1h] [-reason manual] [-firewall firewall.json]
//	watch unban  -dir /var/lib/wea-watch -ip 203.0.113.9 [-firewall firewall.json]
//	watch revoke -dir /var/lib/wea-watch -host web-01
//
// The bot and optional firewall pull-feed secret are configured by environment
// variables (or *_env keys in the firewall JSON config):
//
//	WEA_WATCH_BOT_TOKEN   the watcher's own bot token; empty: alerts are logged, nothing is sent
//	WEA_WATCH_CHAT_ID     chat the alerts go to
//	WEA_WATCH_FEED_TOKEN  optional secret for GET /v1/feed/{ips,ipv4,ipv6}.txt and /v1/feed/bans.json
//	WEA_WATCH_FEED_USER   optional HTTP Basic Auth username for /v1/feed/* (default "wafad")
//
// The watcher holds no pack signing key and no host secret, stores no pack,
// and sends nothing to a host: a heartbeat is answered with a status code
// and no body. Its certificate authority names hosts on the transport only.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"web-edge-agent/internal/center"
	"web-edge-agent/internal/watch"
)

const usage = `usage: watch <command> -dir <data directory> [flags]

  init    create the certificate authority and the server certificate
  token   mint a one-time enrollment token for a host's notifier
  serve   accept heartbeats over HTTPS with mutual TLS, alert on silence, and sync perimeter firewalls
  hosts   print the roster
  bans    print active perimeter firewall bans
  ban     manually add or extend a perimeter firewall ban
  unban   remove an active perimeter firewall ban
  revoke  stop a host's certificate from speaking for it
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "init":
		err = cmdInit(args[1:], stdout, stderr)
	case "token":
		err = cmdToken(args[1:], stdout, stderr)
	case "serve":
		err = cmdServe(ctx, args[1:], stdout, stderr, getenv)
	case "hosts":
		err = cmdHosts(args[1:], stdout, stderr)
	case "bans":
		err = cmdBans(args[1:], stdout, stderr)
	case "ban":
		err = cmdBan(ctx, args[1:], stdout, stderr, getenv)
	case "unban":
		err = cmdUnban(ctx, args[1:], stdout, stderr, getenv)
	case "revoke":
		err = cmdRevoke(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 2
	}
	fmt.Fprintln(stderr, "watch:", err)
	return 1
}

type flags struct {
	fs   *flag.FlagSet
	dir  string
	host string
}

func newFlags(name string, stderr io.Writer, withHost bool) *flags {
	f := &flags{fs: flag.NewFlagSet("watch "+name, flag.ContinueOnError)}
	f.fs.SetOutput(stderr)
	f.fs.StringVar(&f.dir, "dir", "", "data directory")
	if withHost {
		f.fs.StringVar(&f.host, "host", "", "host name")
	}
	return f
}

func (f *flags) parse(args []string, withHost bool) (*center.Store, error) {
	if err := f.fs.Parse(args); err != nil {
		return nil, err
	}
	if f.fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected argument %q", f.fs.Arg(0))
	}
	if f.dir == "" {
		return nil, errors.New("-dir is required")
	}
	if withHost && f.host == "" {
		return nil, errors.New("-host is required")
	}
	return center.OpenStore(f.dir)
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	f := newFlags("init", stderr, false)
	names := f.fs.String("name", "", "comma-separated DNS names and IP addresses notifiers use to reach the watcher")
	if _, err := f.parse(args, false); err != nil {
		return err
	}
	var list []string
	for _, n := range strings.Split(*names, ",") {
		if n = strings.TrimSpace(n); n != "" {
			list = append(list, n)
		}
	}
	if len(list) == 0 {
		return errors.New("-name is required")
	}
	if err := center.InitCA(f.dir, list, time.Now()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "certificate authority created in %s; give ca.crt to each host's notifier\n", f.dir)
	return nil
}

func cmdToken(args []string, stdout, stderr io.Writer) error {
	f := newFlags("token", stderr, true)
	ttl := f.fs.Duration("ttl", center.DefaultTokenLifetime, "how long the token can be used")
	store, err := f.parse(args, true)
	if err != nil {
		return err
	}
	token, err := store.MintToken(f.host, *ttl, time.Now())
	if err != nil {
		return err
	}
	// The token is shown once. The watcher keeps only its hash.
	fmt.Fprintln(stdout, token)
	return nil
}

func cmdRevoke(args []string, stdout, stderr io.Writer) error {
	f := newFlags("revoke", stderr, true)
	store, err := f.parse(args, true)
	if err != nil {
		return err
	}
	if err := store.Revoke(f.host); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s revoked; its notifier needs a new token to enroll again\n", f.host)
	return nil
}

func cmdHosts(args []string, stdout, stderr io.Writer) error {
	f := newFlags("hosts", stderr, false)
	store, err := f.parse(args, false)
	if err != nil {
		return err
	}
	rows, sweptAt, err := watch.Roster(f.dir, store)
	if err != nil {
		return err
	}
	watch.PrintRoster(stdout, rows, sweptAt, time.Now())
	return nil
}

func cmdBans(args []string, stdout, stderr io.Writer) error {
	f := newFlags("bans", stderr, false)
	if _, err := f.parse(args, false); err != nil {
		return err
	}
	now := time.Now()
	bans, err := watch.OpenBanStore(f.dir, watch.BanPolicy{AllowPrivate: true}, now)
	if err != nil {
		return err
	}
	watch.PrintBans(stdout, bans.Active(now), now)
	return nil
}

func loadOptionalFirewallConfig(path string, getenv func(string) string) (*watch.FirewallConfig, error) {
	if path != "" {
		return watch.LoadFirewallConfig(path, getenv)
	}
	if strings.TrimSpace(getenv(watch.EnvFeedToken)) != "" {
		cfg := &watch.FirewallConfig{}
		if err := cfg.Resolve(getenv); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	return nil, nil
}

func cmdBan(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	f := newFlags("ban", stderr, false)
	ip := f.fs.String("ip", "", "attacker IP address to ban")
	ttl := f.fs.Duration("ttl", 0, "ban duration (default from firewall config or 1h)")
	reason := f.fs.String("reason", "manual", "short reason recorded with the ban")
	fwPath := f.fs.String("firewall", "", "optional firewall JSON config (policy and push targets)")
	if _, err := f.parse(args, false); err != nil {
		return err
	}
	if strings.TrimSpace(*ip) == "" {
		return errors.New("-ip is required")
	}
	cfg, err := loadOptionalFirewallConfig(*fwPath, getenv)
	if err != nil {
		return err
	}
	var policy watch.BanPolicy
	if cfg != nil {
		if policy, err = cfg.Policy(); err != nil {
			return err
		}
	}
	now := time.Now()
	bans, err := watch.OpenBanStore(f.dir, policy, now)
	if err != nil {
		return err
	}
	ch, err := bans.ManualBan(*ip, *ttl, *reason, now)
	if err != nil {
		return err
	}
	if cfg != nil && len(cfg.Targets) > 0 {
		disp, err := watch.NewFirewallDispatcher(cfg.Targets, func(format string, a ...any) {
			fmt.Fprintln(stderr, "watch: "+fmt.Sprintf(format, a...))
		}, nil, time.Now)
		if err != nil {
			return err
		}
		disp.DispatchSync(ctx, ch)
		disp.Close()
	}
	fmt.Fprintf(stdout, "banned %s until %s\n", ch.Entry.IP, ch.Entry.ExpiresAt.UTC().Format(time.RFC3339))
	return nil
}

func cmdUnban(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	f := newFlags("unban", stderr, false)
	ip := f.fs.String("ip", "", "IP address to unban")
	fwPath := f.fs.String("firewall", "", "optional firewall JSON config (push targets)")
	if _, err := f.parse(args, false); err != nil {
		return err
	}
	if strings.TrimSpace(*ip) == "" {
		return errors.New("-ip is required")
	}
	cfg, err := loadOptionalFirewallConfig(*fwPath, getenv)
	if err != nil {
		return err
	}
	now := time.Now()
	bans, err := watch.OpenBanStore(f.dir, watch.BanPolicy{AllowPrivate: true}, now)
	if err != nil {
		return err
	}
	ch, found, err := bans.Unban(*ip, now)
	if err != nil {
		return err
	}
	if !found {
		fmt.Fprintf(stdout, "%s is not currently banned\n", strings.TrimSpace(*ip))
		return nil
	}
	if cfg != nil && len(cfg.Targets) > 0 {
		disp, err := watch.NewFirewallDispatcher(cfg.Targets, func(format string, a ...any) {
			fmt.Fprintln(stderr, "watch: "+fmt.Sprintf(format, a...))
		}, nil, time.Now)
		if err != nil {
			return err
		}
		disp.DispatchSync(ctx, ch)
		disp.Close()
	}
	fmt.Fprintf(stdout, "unbanned %s\n", ch.Entry.IP)
	return nil
}

type serveOpts struct {
	firewall   *watch.FirewallConfig
	feedListen string
	eventLog   bool
}

func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	f := newFlags("serve", stderr, false)
	listen := f.fs.String("listen", "", "private address to listen on, host:port")
	fwPath := f.fs.String("firewall", "", "optional perimeter firewall JSON config file")
	feedListen := f.fs.String("feed-listen", "", "optional separate HTTPS host:port for /v1/feed/* (TLS 1.2+)")
	evLog := f.fs.Bool("event-log", false, "write fleet and firewall ECS JSONL events to <dir>/events.jsonl")
	store, err := f.parse(args, false)
	if err != nil {
		return err
	}
	if *listen == "" {
		return errors.New("-listen is required")
	}
	fwCfg, err := loadOptionalFirewallConfig(*fwPath, getenv)
	if err != nil {
		return err
	}
	if *feedListen != "" && (fwCfg == nil || fwCfg.FeedToken == "") {
		return fmt.Errorf("-feed-listen requires %s or feed_token in -firewall config", watch.EnvFeedToken)
	}
	bot, err := watch.BotFromEnv(getenv)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	if getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(100 << 20)
	}
	fmt.Fprintf(stdout, "watch listening on %s\n", ln.Addr())
	return serveWithOpts(ctx, ln, f.dir, store, bot, serveOpts{
		firewall:   fwCfg,
		feedListen: *feedListen,
		eventLog:   *evLog,
	}, stderr)
}

// serve runs the sweeps and the HTTPS server on ln until ctx is done.
func serve(ctx context.Context, ln net.Listener, dir string, store *center.Store, bot *watch.Bot, log io.Writer) error {
	return serveWithOpts(ctx, ln, dir, store, bot, serveOpts{}, log)
}

func serveWithOpts(ctx context.Context, ln net.Listener, dir string, store *center.Store, bot *watch.Bot, opts serveOpts, log io.Writer) error {
	ca, err := center.LoadCA(dir)
	if err != nil {
		ln.Close()
		return err
	}
	tlsConfig, err := center.TLSConfig(dir, ca)
	if err != nil {
		ln.Close()
		return err
	}
	now := time.Now()
	w, err := watch.Open(dir, store, now)
	if err != nil {
		ln.Close()
		return err
	}
	w.Log = log
	if opts.eventLog {
		w.EnableEventLog()
	}
	if opts.firewall != nil {
		if err := w.EnableFirewalls(opts.firewall, now); err != nil {
			w.Close()
			ln.Close()
			return err
		}
	}
	defer w.Close()
	if bot != nil {
		w.Alert = bot
	} else {
		fmt.Fprintf(log, "watch: %s is not set: alerts are logged here and nothing is sent\n", watch.EnvToken)
	}

	var feedSrv *http.Server
	var feedLn net.Listener
	if opts.feedListen != "" {
		feedLn, err = net.Listen("tcp", opts.feedListen)
		if err != nil {
			ln.Close()
			return err
		}
		feedTLS := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: tlsConfig.Certificates,
		}
		feedSrv = &http.Server{
			Handler:           w.FeedHandler(w.FeedUser, w.FeedToken),
			TLSConfig:         feedTLS,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       time.Minute,
			MaxHeaderBytes:    8 << 10,
		}
	}

	srv := &http.Server{
		Handler:           w.Handler(ca),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	swept := make(chan struct{})
	go func() { defer close(swept); w.Run(ctx, 0) }()
	done := make(chan error, 2)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	if feedSrv != nil {
		go func() {
			if ferr := feedSrv.ServeTLS(feedLn, "", ""); ferr != nil && !errors.Is(ferr, http.ErrServerClosed) {
				done <- ferr
			}
		}()
	}
	select {
	case err = <-done:
	case <-ctx.Done():
		shut, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		srv.Shutdown(shut)
		if feedSrv != nil {
			feedSrv.Shutdown(shut)
		}
		err = nil
	}
	cancel()
	<-swept
	return err
}
