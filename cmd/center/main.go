// Command center is the private control center of SPEC.md section 4. It
// enrolls hosts, issues their client certificates, records what they report,
// and stores and hands out signed packs.
//
//	center init    -dir /var/lib/center -name center.internal
//	center token   -dir /var/lib/center -host web-01
//	center addpack -dir /var/lib/center -file web-01.pack
//	center serve   -dir /var/lib/center -listen 10.0.0.5:8443
//	center hosts   -dir /var/lib/center
//	center cases   -dir /var/lib/center -host web-01
//	center revoke  -dir /var/lib/center -host web-01
//	center return  -dir /var/lib/center -host web-01
//
// The center holds no pack signing key and has no command that signs.
// addpack takes a file that packsign already signed on an operator
// workstation and stores it byte for byte.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"web-edge-agent/internal/center"
	"web-edge-agent/internal/pack"
)

const usage = `usage: center <command> -dir <data directory> [flags]

  init     create the certificate authority and the server certificate
  token    mint a one-time enrollment token for a host
  addpack  store a pack that packsign signed
  serve    serve agents over HTTPS with mutual TLS
  hosts    list enrolled hosts
  cases    list the cases of a host
  revoke   stop a host's certificate from speaking for it
  return   put a bypassed host back behind its front door
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	commands := map[string]func([]string, io.Writer, io.Writer) error{
		"init": cmdInit, "token": cmdToken, "addpack": cmdAddPack, "serve": cmdServe,
		"hosts": cmdHosts, "cases": cmdCases, "revoke": cmdRevoke, "return": cmdReturn,
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err := cmd(args[1:], stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 2
		}
		fmt.Fprintln(stderr, "center:", err)
		return 1
	}
	return 0
}

type common struct {
	fs   *flag.FlagSet
	dir  string
	host string
}

func newFlags(name string, stderr io.Writer, withHost bool) *common {
	c := &common{fs: flag.NewFlagSet("center "+name, flag.ContinueOnError)}
	c.fs.SetOutput(stderr)
	c.fs.StringVar(&c.dir, "dir", "", "data directory")
	if withHost {
		c.fs.StringVar(&c.host, "host", "", "host name")
	}
	return c
}

func (c *common) parse(args []string, withHost bool) (*center.Store, error) {
	if err := c.fs.Parse(args); err != nil {
		return nil, err
	}
	if c.fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected argument %q", c.fs.Arg(0))
	}
	if c.dir == "" {
		return nil, errors.New("-dir is required")
	}
	if withHost && c.host == "" {
		return nil, errors.New("-host is required")
	}
	return center.OpenStore(c.dir)
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	c := newFlags("init", stderr, false)
	names := c.fs.String("name", "", "comma-separated DNS names and IP addresses agents use to reach the center")
	if _, err := c.parse(args, false); err != nil {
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
	if err := center.InitCA(c.dir, list, time.Now()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "certificate authority created in %s; give ca.crt to the installer\n", c.dir)
	return nil
}

func cmdToken(args []string, stdout, stderr io.Writer) error {
	c := newFlags("token", stderr, true)
	ttl := c.fs.Duration("ttl", center.DefaultTokenLifetime, "how long the token can be used")
	store, err := c.parse(args, true)
	if err != nil {
		return err
	}
	token, err := store.MintToken(c.host, *ttl, time.Now())
	if err != nil {
		return err
	}
	// The token is shown once. The center keeps only its hash.
	fmt.Fprintln(stdout, token)
	return nil
}

func cmdAddPack(args []string, stdout, stderr io.Writer) error {
	c := newFlags("addpack", stderr, false)
	file := c.fs.String("file", "", "pack file signed by packsign")
	store, err := c.parse(args, false)
	if err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-file is required")
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, pack.MaxSize+1))
	if err != nil {
		return err
	}
	info, err := store.AddPack(raw)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "stored pack for %s: sequence %d, expires %s, signing key %s\n",
		info.Host, info.Sequence, info.Expires.UTC().Format(time.RFC3339), info.KeyID)
	return nil
}

func cmdHosts(args []string, stdout, stderr io.Writer) error {
	c := newFlags("hosts", stderr, false)
	store, err := c.parse(args, false)
	if err != nil {
		return err
	}
	hosts, err := store.Hosts()
	if err != nil {
		return err
	}
	now := time.Now()
	for i := range hosts {
		h := &hosts[i]
		enrolled := "enrolled"
		if h.CertSHA256 == "" {
			enrolled = "revoked"
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\tos=%q\tpack=%d\tlast_seen=%s\n",
			h.Name, store.State(h, now), enrolled, h.OS, h.PackSequence, h.LastSeen.Format(time.RFC3339))
	}
	return nil
}

func cmdCases(args []string, stdout, stderr io.Writer) error {
	c := newFlags("cases", stderr, true)
	store, err := c.parse(args, true)
	if err != nil {
		return err
	}
	list, err := store.Cases(c.host)
	if err != nil {
		return err
	}
	for _, k := range list {
		// %q keeps every reported string escaped plain text.
		fmt.Fprintf(stdout, "%d\t%s\trule=%q\tunit=%q\taction=%s\tupdated=%s\treason=%q\n",
			k.ID, k.State, k.Rule, k.Unit, k.Action, k.UpdatedAt.Format(time.RFC3339), k.Reason)
	}
	return nil
}

func cmdRevoke(args []string, stdout, stderr io.Writer) error {
	c := newFlags("revoke", stderr, true)
	store, err := c.parse(args, true)
	if err != nil {
		return err
	}
	if err := store.Revoke(c.host); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s revoked; it needs a new token to enroll again\n", c.host)
	return nil
}

func cmdReturn(args []string, stdout, stderr io.Writer) error {
	c := newFlags("return", stderr, true)
	store, err := c.parse(args, true)
	if err != nil {
		return err
	}
	if err := store.ReturnHost(c.host); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s is no longer marked bypassed\n", c.host)
	return nil
}

func cmdServe(args []string, stdout, stderr io.Writer) error {
	c := newFlags("serve", stderr, false)
	listen := c.fs.String("listen", "", "private address to listen on, host:port")
	store, err := c.parse(args, false)
	if err != nil {
		return err
	}
	if *listen == "" {
		return errors.New("-listen is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "center listening on %s\n", ln.Addr())
	return serve(ctx, ln, c.dir, store)
}

// serve runs the HTTPS server on ln until ctx is done.
func serve(ctx context.Context, ln net.Listener, dir string, store *center.Store) error {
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
	srv := &http.Server{
		Handler:           (&center.Server{Store: store, CA: ca}).Handler(),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut)
		return nil
	}
}
