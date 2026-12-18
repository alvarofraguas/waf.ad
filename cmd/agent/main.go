// Command agent is the host agent of SPEC.md sections 4 and 5, with the
// control center folded in. One binary runs as two processes:
//
//	agent run     -dir DIR -config FILE   root / LocalSystem
//	agent notify  -socket PATH            its own unprivileged account
//
// "agent run" reads the front door's hit queue, keeps cases and the host
// record in DIR, runs the scheduled checks and the database audit readers,
// applies the signed pack, and sends typed notices to the notifier over a
// local socket (a pair of named pipes on Windows). It never parses HTTP and
// makes no network call.
//
// "agent notify" is the only process that talks to Telegram and Ollama. Its
// configuration is environment variables only:
//
//	WEA_TELEGRAM_BOT_TOKEN        the host's bot token; empty: notices are logged, nothing is sent
//	WEA_TELEGRAM_CHAT_ID          chat the messages go to and taps must come from
//	WEA_TELEGRAM_ALLOW_USER_IDS   Telegram user ids whose taps count, separated by commas
//	WEA_TELEGRAM_SEND_INTERVAL    least time between two messages to the chat, such as "3s"; empty: 3s
//	WEA_OLLAMA_ENDPOINT           chat completions address; empty: the SPEC section 14 endpoint
//	WEA_OLLAMA_MODEL              model id; empty or "off": the fixed template summarizes
//	OLLAMA_API_KEY                the Ollama key
//
// No notice is dropped on the way to Telegram. "agent run" keeps each notice
// in DIR/outbox.json until "agent notify" acknowledges that Telegram took it;
// the notifier paces its sends and waits out a 429 reply for the time
// Telegram names. A case that needs the operator has its own message at
// once. Hits the front door already rejected are one message for the first
// of a source and one digest per source and digest window (10 minutes;
// "digest_minutes" in the host wiring file) for the rest. Cases from before
// a notifier with a bot token first connected are one backlog summary.
//
// Operator commands, run on the host:
//
//	agent addpack -dir DIR [-host NAME] [-config FILE] FILE   verify a signed pack and put it in force
//	agent status  -dir DIR                     pack sequence, case counts, notifier connected or not
//	agent egress  -dir DIR [-remove] [-print]  apply, remove or print the egress plan of the pack in force
//	agent blocks  -dir DIR -remove [-print]    remove every block_ip in force (uninstall runs it)
//	agent profiles -dir DIR -remove            Windows: take back every permission profile the agent applied (uninstall runs it)
//	agent sysmon-config -config FILE -out XML  write the Sysmon configuration for this host's sites and print its SHA-256
//	agent backup  -dir DIR -out PATH           copy state files to PATH for disaster recovery
//	agent restore -dir DIR -from PATH          restore state files from a backup into DIR
//	agent -version                             the version stamp this binary was linked with
//	agent inventory [-dir DIR] [-host NAME]    print the host's package list in the layout packsnap reads
//	agent integrity -dir DIR -config FILE [-accept [-only NAMES]]   compare the agent's own files with the record, or record them (or only the named items) again
//	agent baseline -dir DIR -config FILE -accept   record the host's persistence items (services, cron, keys, tasks) as they are now
//	agent upgrade -dir DIR -sha256 HEX FILE    replace the agent's program; roll back when the new one does not run
//	agent upgrade -dir DIR -rollback           put back the program the last upgrade kept
//
// The version stamp is set when the binaries are linked (internal/build);
// "agent status" prints it, and for a running agent the stamp and SHA-256 of
// the program that runs, the result of its integrity check, and what each
// site's ring showed of the request rate.
//
// "agent run" sends one heartbeat a minute to the notifier for the fleet
// watcher (SPEC.md section 13.1): pack sequence, feed and audit status,
// bypass state, case counts, version, program hash and integrity. Its
// scheduled pass checks the agent's own programs, unit files or tasks,
// signing.pub, audit rules file, Sysmon configuration and egress table
// against DIR/integrity.json; any difference is one needs_help case.
// "agent integrity -accept" records them again after a change you made.
//
// "agent upgrade" downloads nothing. FILE is on the host already, and HEX
// is the SHA-256 the build host printed, passed by another path than the
// file. A file with another hash is refused and nothing changes. Exit
// status: 0 upgraded; 1 refused, nothing changed; 3 the new program failed
// its check and the previous one runs again; 4 the previous one fails too.
//
// "agent addpack" names each entry of the pack that a reader on the host
// refuses, clamps or ignores (the check packsign runs before signing). The
// pack is in force either way and "agent run" opens one needs_help case that
// names the same entries.
//
// "agent sysmon-config" installs nothing. The operator loads the file it
// writes ("sysmon -c XML") and puts the printed value in the host wiring as
// sysmon_config_sha256; the scheduled exec-feed check then compares it with
// the hash Sysmon reports for its loaded configuration.
//
// Posture and code fixes (SPEC.md sections 11.1 and 12). "agent run" scans
// each site with the scheduled checks: the site wiring names doc_root,
// configs, web_user and probes. A plan of the auto tier (a front-door
// deny-path, strip-header or add-header; world-write taken away; a secret
// file made owner-only) is applied at once and its case offers Undo. A plan
// of the approve tier waits behind an Apply button. A web server service
// that runs as root or LocalSystem is reported and never changed.
//
// A code fix is drafted only for a site the pack lists under
// "codefix-sites", and only for a file whose hash is the first-start
// baseline's or one the pack publishes; any other file is not sent, and its
// case offers Quarantine. The file leaves "agent run" with its secret
// values masked; "agent notify" makes the model call and hands the reply
// back as data. The validated diff goes to Telegram with Apply fix and
// Discard fix. Only a fix the agent recognizes by structure as one of the
// templates the pack arms under "codefix-templates", within the threshold
// "codefix-max-lines", is applied without a tap. Every fix is written as
// the file's owner ("agent writefix", started with that account's identity
// only), keeps the original in DIR/codefix, offers Undo fix, and is rolled
// back when a probe or a unit of the site fails inside the window
// ("codefix-rollback-seconds", 10 minutes when unset).
//
// "agent rules" prints the rules update in force (SPEC.md section 11.6).
// With a file it verifies that file with the host's rules key and leaves
// it for the running agent, for a host whose notifier reaches no network.
// The automated update is printed beside it with the states of its
// patterns, and a file of that kind is verified with the automation key.
//
// "agent misses" prints the shapes the host kept of requests that passed
// after a refusal, the refusals counted as wrong and the range each published
// rule was seen in that day (SPEC.md section 6.11), for each day kept, as the plain
// text of the batches that would hold them. "agent report CASE" prints what
// a report of a wrong refusal holds (the rule, the place, the versions and
// the shape of the refused value, never the value) and the address of the
// filled-in issue form; -wrong also keeps the record with the day's. Neither
// makes a network call.
//
// "agent settings" prints the host settings (SPEC.md section 11.5): a short
// list of thresholds about the host's own upkeep, such as whether it may
// restart by itself to finish security updates. With NAME VALUE it sets one
// on the host, over the pack's value; -unset NAME gives it back to the pack.
// "agent run" takes the change on its next pass and tells the operator. A
// pack that sets "host-settings" to 0 pins every one of them to the pack.
//
// There is no enrollment, no certificate authority and no HTTP API. The
// binary holds no signing key: packs are signed on the operator workstation
// with packsign and verified here against the operator public key in
// DIR/signing.pub.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"web-edge-agent/internal/agent"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/notify"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/service"
)

const usage = `usage:
  agent run     -dir DIR -config FILE
  agent notify  -socket PATH [-env-file FILE]
  agent addpack -dir DIR [-host NAME] [-config FILE] FILE
  agent status  -dir DIR
  agent settings -dir DIR [NAME VALUE | -unset NAME]
  agent misses -dir DIR
  agent report -dir DIR [-wrong] CASE
  agent rules -dir DIR [FILE]
  agent egress  -dir DIR [-remove] [-print]
  agent blocks  -dir DIR -remove [-print]
  agent profiles -dir DIR -remove
  agent sysmon-config -config FILE -out XML
  agent backup  -dir DIR -out PATH
  agent restore -dir DIR -from PATH
  agent inventory [-dir DIR] [-host NAME] [-installer apt|dnf|msu]
  agent integrity -dir DIR -config FILE [-accept [-only binary:frontdoor,binary:attach]]
  agent baseline -dir DIR -config FILE -accept
  agent upgrade -dir DIR -sig FILE -version STAMP -arch OS/ARCH [-sha256 HEX] [-manifest SHA256SUMS] [-settle SECONDS] FILE
  agent upgrade -dir DIR -sha256 HEX [-manifest SHA256SUMS] [-settle SECONDS] FILE
  agent upgrade -dir DIR -rollback [-settle SECONDS]
  agent -version
`

func main() {
	os.Exit(service.Main("agent", os.Args[1:], os.Stderr, serve))
}

// serve is the program under package service: as a Windows service ("run"
// and "notify"), or started directly. With a leading -log-file its messages
// are kept in that capped file.
func serve(ctx context.Context, args []string, stderr io.Writer, _ <-chan struct{}) int {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	env := agent.HostEnv()
	env.Log = stderr
	err := run(ctx, args, os.Stdout, stderr, os.Getenv, env)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 2
	}
	fmt.Fprintln(stderr, "agent:", err)
	var failed *agent.UpgradeError
	if errors.As(err, &failed) {
		return failed.Code
	}
	return 1
}

// maxEnvFile bounds the notifier's environment file.
const maxEnvFile = 64 << 10

// envFile is "notify -env-file": the notifier's configuration read from a
// file of NAME=VALUE lines instead of the process environment, for a
// Windows service, which has no EnvironmentFile. A name the file sets
// answers from the file, any other from getenv. Nothing is put in the
// process environment, so a program the notifier might start inherits no
// secret. Lines that are empty, start with # or are not NAME=VALUE are
// skipped.
func envFile(path string, getenv func(string) string) (func(string) string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEnvFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEnvFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxEnvFile)
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		name, value, found := strings.Cut(line, "=")
		if !found || strings.HasPrefix(line, "#") || !envName(name) {
			continue
		}
		values[name] = strings.TrimSpace(value)
	}
	return func(name string) string {
		if value, set := values[name]; set {
			return value
		}
		return getenv(name)
	}, nil
}

// envName reports whether s is a variable name as the env file writes one.
func envName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, env *agent.Env) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return flag.ErrHelp
	}
	verb := args[0]
	fs := flag.NewFlagSet("agent "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the agent's directory")
	needDir := func(maxArgs int) error {
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" {
			return errors.New("-dir DIR is required")
		}
		if fs.NArg() > maxArgs {
			return fmt.Errorf("unexpected argument %q", fs.Arg(maxArgs))
		}
		return nil
	}
	switch verb {
	case "-version", "--version":
		fmt.Fprintln(stdout, build.Line("agent"))
		return nil
	case "inventory":
		fs = flag.NewFlagSet("agent inventory", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dir := fs.String("dir", "", "the agent's directory, for the host name in its record")
		host := fs.String("host", "", "host name the inventory is for")
		installer := fs.String("installer", "", "apt, dnf or msu (Windows); empty: the Windows inventory on Windows, else the package database that answers")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		name, err := agent.InventoryHost(*dir, *host)
		if err != nil {
			return err
		}
		return agent.Inventory(ctx, env, name, *installer, stdout)
	case "integrity":
		config := fs.String("config", "", "host wiring file")
		accept := fs.Bool("accept", false, "record the agent's own files as they are now")
		only := fs.String("only", "", "with -accept: record only these items (comma-separated, such as binary:frontdoor,binary:attach) and keep the rest of the record")
		if err := needDir(0); err != nil {
			return err
		}
		if *config == "" {
			return errors.New("-config FILE is required")
		}
		if *only != "" && !*accept {
			return errors.New("-only goes with -accept")
		}
		cfg, err := agent.LoadConfig(*config)
		if err != nil {
			return err
		}
		if *accept && *only != "" {
			var names []string
			for _, name := range strings.Split(*only, ",") {
				names = append(names, strings.TrimSpace(name))
			}
			items, err := agent.AcceptIntegrityItems(ctx, *dir, cfg, env, names)
			if err != nil {
				return err
			}
			word := "items"
			if len(items) == 1 {
				word = "item"
			}
			fmt.Fprintf(stdout, "%d %s recorded in %s\n", len(items), word, filepath.Join(*dir, agent.FileIntegrity))
			return nil
		}
		if *accept {
			items, err := agent.AcceptIntegrity(ctx, *dir, cfg, env)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "%d items recorded in %s\n", len(items), filepath.Join(*dir, agent.FileIntegrity))
			return nil
		}
		drift, err := agent.PrintIntegrity(ctx, *dir, cfg, env, stdout)
		if err == nil && drift {
			err = errors.New("the agent's own files differ from the record")
		}
		return err
	case "baseline":
		config := fs.String("config", "", "host wiring file")
		accept := fs.Bool("accept", false, "record the host's persistence items as they are now")
		if err := needDir(0); err != nil {
			return err
		}
		if *config == "" || !*accept {
			return errors.New("baseline takes -config FILE and -accept")
		}
		cfg, err := agent.LoadConfig(*config)
		if err != nil {
			return err
		}
		n, err := agent.AcceptBaseline(*dir, cfg, env)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%d persistence items recorded in %s; the running agent reads the record on its next scheduled pass\n", n, filepath.Join(*dir, agent.FileBaseline))
		return nil
	case "upgrade":
		want := fs.String("sha256", "", "SHA-256 of the new program, 64 hex digits")
		sig := fs.String("sig", "", "detached ed25519 release signature from packsign sign-release")
		version := fs.String("version", "", "version stamp the signature covers")
		arch := fs.String("arch", runtime.GOOS+"/"+runtime.GOARCH, "OS/ARCH the signature covers")
		rollback := fs.Bool("rollback", false, "put back the program the last upgrade kept")
		settle := fs.Int("settle", int(agent.DefaultSettle/time.Second), "seconds the restarted agent must stay up")
		manifest := fs.String("manifest", "", "the release's SHA256SUMS (SHA256SUMS.sig beside it): also record the front door and attach programs it lists")
		if err := needDir(1); err != nil {
			return err
		}
		if *settle < 1 || *settle > 600 {
			return errors.New("-settle is a number of seconds from 1 to 600")
		}
		up := &agent.Upgrader{Env: env, Dir: *dir, Settle: time.Duration(*settle) * time.Second, Out: stdout,
			Sig: *sig, Version: *version, Arch: *arch, Manifest: *manifest}
		if *rollback {
			if *want != "" || *sig != "" || *manifest != "" || fs.NArg() != 0 {
				return errors.New("-rollback takes no -sha256, -sig, -manifest or file")
			}
			return up.Rollback(ctx)
		}
		if fs.NArg() != 1 {
			return errors.New("upgrade takes one file: the new program")
		}
		if *sig != "" && *version == "" {
			return errors.New("-version is required with -sig")
		}
		return up.Upgrade(ctx, *want, fs.Arg(0))
	case agent.VerbWriteFix:
		// Started by "agent run" as the owner of one site file, with the
		// new content on standard input. It is not an operator command.
		// The file is reached through the site root, never by its
		// whole name.
		if len(args) != 3 || !filepath.IsAbs(args[1]) || !filepath.IsAbs(args[2]) {
			return errors.New("writefix takes the site root and the file, both absolute")
		}
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return err
		}
		return agent.WriteFix(args[1], args[2], data)
	case "run":
		config := fs.String("config", "", "host wiring file")
		if err := needDir(0); err != nil {
			return err
		}
		if *config == "" {
			return errors.New("-config FILE is required")
		}
		cfg, err := agent.LoadConfig(*config)
		if err != nil {
			return err
		}
		return agent.Run(ctx, *dir, cfg, env)
	case "notify":
		fs = flag.NewFlagSet("agent notify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		socket := fs.String("socket", "", "the agent's socket (Windows: the pipe name)")
		envPath := fs.String("env-file", "", "file of NAME=VALUE lines read in place of the environment (Windows service)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *socket == "" || fs.NArg() != 0 {
			return errors.New("-socket PATH is required and takes no other argument")
		}
		if *envPath != "" {
			var err error
			if getenv, err = envFile(*envPath, getenv); err != nil {
				return fmt.Errorf("the environment file cannot be read: %w", err)
			}
		}
		cfg, err := notify.FromEnv(getenv)
		if err != nil {
			return err
		}
		cfg.Log = stderr
		return notify.Serve(ctx, *socket, cfg)
	case "addpack":
		host := fs.String("host", "", "host name the pack's site part is for (needed before the agent first ran)")
		config := fs.String("config", "", "host wiring file: its pack_signatures is applied before the pack is offered")
		if err := needDir(1); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("addpack takes one pack file")
		}
		if *config != "" {
			cfg, err := agent.LoadConfig(*config)
			if err != nil {
				return err
			}
			if *host == "" {
				*host = cfg.Host
			}
			if _, err := agent.RequirePackSignatures(*dir, cfg.Host, cfg.PackSignatures); err != nil {
				return fmt.Errorf("pack_signatures: %w", err)
			}
		}
		p, err := agent.AddPack(*dir, *host, fs.Arg(0), env.Now())
		if err != nil {
			return fmt.Errorf("pack refused, the pack in force stays in force: %w", err)
		}
		fmt.Fprintf(stdout, "pack %d is in force (expires %s)\n", p.Sequence, p.Expires.UTC().Format(time.RFC3339))
		if problems := agent.PackProblems(p); len(problems) > 0 {
			fmt.Fprintf(stdout, "%d entries of this pack are refused, clamped or ignored on the host; the agent opens one needs_help case for them:\n", len(problems))
			for _, pr := range problems {
				fmt.Fprintf(stdout, "  %s\n", strconv.Quote(pr.String()))
			}
		}
		return nil
	case "sysmon-config":
		fs = flag.NewFlagSet("agent sysmon-config", flag.ContinueOnError)
		fs.SetOutput(stderr)
		config := fs.String("config", "", "host wiring file")
		out := fs.String("out", "", "file the Sysmon configuration is written to")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *config == "" || *out == "" || fs.NArg() != 0 {
			return errors.New("-config FILE and -out XML are required")
		}
		cfg, err := agent.LoadConfig(*config)
		if err != nil {
			return err
		}
		text, sum := agent.SysmonConfig(cfg)
		if err := os.WriteFile(*out, []byte(text), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "sysmon_config_sha256 %s\n", sum)
		return nil
	case "status":
		if err := needDir(0); err != nil {
			return err
		}
		return agent.Status(*dir, stdout, env.Now())
	case "settings":
		unset := fs.String("unset", "", "remove the host's value of NAME, so the pack's is in force again")
		if err := needDir(2); err != nil {
			return err
		}
		switch {
		case *unset != "" && fs.NArg() == 0:
			if err := agent.UnsetHostSetting(*dir, *unset); err != nil {
				return err
			}
		case *unset == "" && fs.NArg() == 2:
			value, err := strconv.ParseUint(fs.Arg(1), 10, 32)
			if err != nil {
				return fmt.Errorf("settings: %q is not a number", fs.Arg(1))
			}
			if err := agent.SetHostSetting(*dir, fs.Arg(0), value); err != nil {
				return err
			}
		case *unset == "" && fs.NArg() == 0:
		default:
			return errors.New("settings takes nothing, NAME VALUE, or -unset NAME")
		}
		return agent.PrintHostSettings(*dir, stdout)
	case "misses":
		if err := needDir(0); err != nil {
			return err
		}
		return agent.PrintMisses(*dir, stdout)
	case "report":
		wrong := fs.Bool("wrong", false, "keep the refusal as wrong with the day's records, for the next batch")
		if err := needDir(1); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("report takes the number of a case")
		}
		id, err := strconv.ParseUint(fs.Arg(0), 10, 64)
		if err != nil {
			return fmt.Errorf("report: %q is not the number of a case", fs.Arg(0))
		}
		r, err := agent.ReportCase(*dir, id)
		if err != nil {
			return err
		}
		r.Print(stdout)
		if *wrong {
			if err := r.MarkWrong(*dir); err != nil {
				return err
			}
			fmt.Fprintln(stdout, "\nmarked as wrong; the running agent keeps the record on its next pass while \"telemetry\" is 1 or 2")
		}
		return nil
	case "rules":
		if err := needDir(1); err != nil {
			return err
		}
		if fs.NArg() == 1 {
			raw, err := os.ReadFile(fs.Arg(0))
			if err != nil {
				return err
			}
			if agent.IsAutoRules(raw) {
				u, err := agent.OfferAutoRules(*dir, raw)
				if err != nil {
					return err
				}
				fmt.Fprintf(stdout, "automated rules update %d of %s (%d patterns) verified; the running agent checks what it adds and takes it on its next pass\n",
					u.Sequence, u.Issued.UTC().Format("2006-01-02"), len(u.Patterns))
				return nil
			}
			u, err := agent.OfferRules(*dir, raw)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "rules update %d of %s (%d patterns) verified; the running agent takes it on its next pass\n",
				u.Sequence, u.Issued.UTC().Format("2006-01-02"), len(u.Patterns))
			return nil
		}
		return agent.PrintRules(*dir, stdout)
	case "egress":
		remove := fs.Bool("remove", false, "remove the agent's egress table instead of loading it")
		print := fs.Bool("print", false, "print the commands and run nothing")
		if err := needDir(0); err != nil {
			return err
		}
		return egressCommand(ctx, *dir, *remove, *print, stdout, env)
	case "profiles":
		remove := fs.Bool("remove", false, "take back every permission profile the agent applied (Windows)")
		if err := needDir(0); err != nil {
			return err
		}
		if !*remove {
			return errors.New("profiles: only -remove is known")
		}
		units, err := agent.RemoveWinProfiles(ctx, *dir, env)
		for _, unit := range units {
			fmt.Fprintf(stdout, "permission profile of %s taken back\n", unit)
		}
		return err
	case "blocks":
		remove := fs.Bool("remove", false, "remove every block_ip the agent has in force")
		print := fs.Bool("print", false, "print the commands and run nothing")
		if err := needDir(0); err != nil {
			return err
		}
		if !*remove {
			return errors.New("blocks: only -remove is known")
		}
		cmds, err := agent.BlockRemoveCommands(env.GOOS, *dir)
		if err != nil {
			return err
		}
		for _, c := range cmds {
			if *print {
				printCommand(stdout, c)
				continue
			}
			if err := env.Runner.Run(ctx, c); err != nil && !c.MayFail {
				return fmt.Errorf("%s: %w", c.Argv[0], err)
			}
		}
		return nil
	case "backup":
		out := fs.String("out", "", "directory to write the backup to")
		if err := needDir(0); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("-out PATH is required")
		}
		return agent.Backup(*dir, *out, env.Now(), stdout)
	case "restore":
		from := fs.String("from", "", "directory holding the backup")
		if err := needDir(0); err != nil {
			return err
		}
		if *from == "" {
			return errors.New("-from PATH is required")
		}
		return agent.Restore(*from, *dir, stdout)
	}
	fmt.Fprint(stderr, usage)
	return fmt.Errorf("unknown command %q", verb)
}

// egressCommand applies, removes or prints the egress plan of the pack in
// force. Uninstall runs it with -remove.
func egressCommand(ctx context.Context, dir string, remove, print bool, stdout io.Writer, env *agent.Env) error {
	goos := env.GOOS
	if print && goos != "windows" {
		goos = "linux" // the Linux plan prints anywhere
	}
	var cmds []attach.Command
	if remove {
		cmds = agent.EgressRemoveCommands(goos)
	} else {
		p, err := packInForce(dir)
		if err != nil {
			return err
		}
		set, err := agent.EgressCommands(goos, p)
		if err != nil {
			return err
		}
		cmds = set.Commands
		for _, port := range set.Unenforced {
			fmt.Fprintf(stdout, "# loopback admin port %d is not enforced on Windows\n", port)
		}
		for _, name := range set.Services {
			fmt.Fprintf(stdout, "# the rule for service %s matches only while its SID type is unrestricted or restricted (sc.exe qsidtype)\n", name)
		}
	}
	if len(cmds) == 0 && !print {
		return fmt.Errorf("the egress plan needs Linux or Windows, not %s; -print works anywhere", runtime.GOOS)
	}
	for _, c := range cmds {
		if print {
			printCommand(stdout, c)
			continue
		}
		if err := env.Runner.Run(ctx, c); err != nil && !c.MayFail {
			return fmt.Errorf("%s: %w", c.Argv[0], err)
		}
	}
	return nil
}

func packInForce(dir string) (*pack.Pack, error) {
	var host agent.HostRecord
	data, err := os.ReadFile(filepath.Join(dir, agent.FileHost))
	if err != nil {
		return nil, fmt.Errorf("no host record in %s: run the agent or addpack first", dir)
	}
	if host, err = agent.ParseHostRecord(data); err != nil {
		return nil, err
	}
	store, err := pack.NewStore(host.Host, filepath.Join(dir, agent.FilePackState), cases.NewBook())
	if err != nil {
		return nil, err
	}
	p := store.Current()
	if p == nil {
		return nil, errors.New("no pack is in force")
	}
	return p, nil
}

// printCommand writes a command as separate arguments, and its standard
// input under it.
func printCommand(w io.Writer, c attach.Command) {
	parts := make([]string, len(c.Argv))
	for i, a := range c.Argv {
		parts[i] = a
		if a == "" || strings.ContainsAny(a, " \t\"'") {
			parts[i] = strconv.Quote(a)
		}
	}
	fmt.Fprintln(w, strings.Join(parts, " "))
	if c.Stdin != "" {
		for _, l := range strings.Split(strings.TrimRight(c.Stdin, "\n"), "\n") {
			fmt.Fprintf(w, "    | %s\n", l)
		}
	}
}
