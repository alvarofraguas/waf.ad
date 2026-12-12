package frontdeploy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/agent"
)

// TestSetupDetectWebServers tests deploy/linux/setup.sh --detect-only --json
// against synthetic nginx, apache2, caddy, tomcat, and Let's Encrypt trees.
func TestSetupDetectWebServers(t *testing.T) {
	sh := bash(t)

	t.Run("nginx with letsencrypt", func(t *testing.T) {
		root := t.TempDir()
		mustWrite := func(rel, body string) {
			p := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite("etc/nginx/nginx.conf", "user www-data;\nworker_processes auto;\n")
		mustWrite("etc/nginx/sites-enabled/default", `
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl http2;
    root /var/www/app;
}
`)
		mustWrite("etc/letsencrypt/live/example.test/fullchain.pem", "CERT\n")
		mustWrite("etc/letsencrypt/live/example.test/privkey.pem", "KEY\n")

		// Stub ss so host listeners don't interfere.
		stubDir := filepath.Join(t.TempDir(), "stubs")
		if err := os.MkdirAll(stubDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stubDir, "ss"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(sh, "setup.sh", "--detect-only", "--json")
		cmd.Env = append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"WEA_DETECT_ROOT="+root,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("setup.sh --detect-only --json: %v\n%s", err, out)
		}
		var got struct {
			Servers      []string `json:"servers"`
			Services     []string `json:"services"`
			WebUser      string   `json:"web_user"`
			HTTPPorts    []int    `json:"http_ports"`
			HTTPSPorts   []int    `json:"https_ports"`
			DocRoots     []string `json:"doc_roots"`
			TLS          []string `json:"tls"`
			SuggestedMap string   `json:"suggested_map"`
		}
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("invalid JSON from --detect-only --json: %v\n%s", err, out)
		}
		if len(got.Servers) != 1 || got.Servers[0] != "nginx" {
			t.Errorf("servers = %v, want [nginx]", got.Servers)
		}
		if got.WebUser != "www-data" {
			t.Errorf("web_user = %q, want www-data", got.WebUser)
		}
		if len(got.DocRoots) != 1 || got.DocRoots[0] != "/var/www/app" {
			t.Errorf("doc_roots = %v, want [/var/www/app]", got.DocRoots)
		}
		if len(got.TLS) != 1 || got.TLS[0] != "443:/etc/letsencrypt/live/example.test/fullchain.pem:/etc/letsencrypt/live/example.test/privkey.pem" {
			t.Errorf("tls = %v", got.TLS)
		}
		if got.SuggestedMap != "80:18080,443:18443" {
			t.Errorf("suggested_map = %q, want 80:18080,443:18443", got.SuggestedMap)
		}
	})

	t.Run("apache2 with explicit TLS", func(t *testing.T) {
		root := t.TempDir()
		p := filepath.Join(root, "etc", "apache2", "sites-enabled", "000-default.conf")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		conf := `<VirtualHost *:80>
    DocumentRoot /var/www/html
</VirtualHost>
<VirtualHost *:443>
    DocumentRoot /var/www/html
    SSLCertificateFile /etc/ssl/certs/site.crt
    SSLCertificateKeyFile /etc/ssl/private/site.key
</VirtualHost>
`
		if err := os.WriteFile(p, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		stubDir := filepath.Join(t.TempDir(), "stubs")
		if err := os.MkdirAll(stubDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stubDir, "ss"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, "setup.sh", "--detect-only", "--json")
		cmd.Env = append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"WEA_DETECT_ROOT="+root,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("setup.sh --detect-only --json: %v\n%s", err, out)
		}
		text := string(out)
		for _, want := range []string{`"apache2"`, `"apache2.service"`, `"/var/www/html"`, `"443:/etc/ssl/certs/site.crt:/etc/ssl/private/site.key"`} {
			if !strings.Contains(text, want) {
				t.Errorf("apache2 detection missing %s:\n%s", want, text)
			}
		}
	})

	t.Run("caddy and tomcat", func(t *testing.T) {
		root := t.TempDir()
		caddyFile := filepath.Join(root, "etc", "caddy", "Caddyfile")
		if err := os.MkdirAll(filepath.Dir(caddyFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(caddyFile, []byte("http://example.test {\n  root * /srv/caddy\n}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		tomcatXML := filepath.Join(root, "etc", "tomcat10", "server.xml")
		if err := os.MkdirAll(filepath.Dir(tomcatXML), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tomcatXML, []byte(`<Server><Service><Connector port="8080" protocol="HTTP/1.1" /></Service></Server>`), 0o644); err != nil {
			t.Fatal(err)
		}
		stubDir := filepath.Join(t.TempDir(), "stubs")
		if err := os.MkdirAll(stubDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stubDir, "ss"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, "setup.sh", "--detect-only", "--json")
		cmd.Env = append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"WEA_DETECT_ROOT="+root,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("setup.sh --detect-only --json: %v\n%s", err, out)
		}
		text := string(out)
		for _, want := range []string{`"caddy"`, `"tomcat"`, `"/srv/caddy"`, `8080`} {
			if !strings.Contains(text, want) {
				t.Errorf("caddy/tomcat detection missing %s:\n%s", want, text)
			}
		}
	})
}

// TestSetupNonInteractiveOrderedStartup runs deploy/linux/setup.sh in
// non-interactive mode under WEA_INSTALL_ROOT with real frontdoor/attach/agent
// binaries and stubbed systemd/nft/ip/ss, verifying:
//   - agent.json passes internal/agent.LoadConfig (including loopback probes)
//   - notify.env has strict permissions and holds Telegram/Ollama values
//   - wea-notify.service is started ONLY AFTER integrity -accept and status
func TestSetupNonInteractiveOrderedStartup(t *testing.T) {
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader, 0o644)

	// Build real agent binary beside frontdoor/attach in a temp bin dir.
	binDir := t.TempDir()
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binDir+string(os.PathSeparator), "./cmd/frontdoor", "./cmd/attach", "./cmd/agent")
	buildCmd.Dir = repo
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	// Create synthetic nginx config + doc root inside h.root.
	nginxConf := h.path("etc/nginx/sites-enabled/default")
	if err := os.MkdirAll(filepath.Dir(nginxConf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxConf, []byte("server { listen 80; root /var/www/site; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Config file with Mode 1 (auto), Telegram, and Ollama settings.
	cfgFile := filepath.Join(h.dir, "wizard.conf")
	cfgContent := strings.Join([]string{
		"HOST=" + packHost,
		"MAP=80:18080",
		"MODE=1",
		"WEA_TELEGRAM_CHAT_ID=-100123456",
		"WEA_TELEGRAM_ALLOW_USER_IDS=42,99",
		"WEA_OLLAMA_MODEL=qwen2.5-coder:7b",
	}, "\n") + "\n"
	h.write(cfgFile, cfgContent, 0o600)

	// Wrap agent binary? No: real agent binary runs addpack, integrity -accept, and status!
	// Record calls via systemctl stub in h.calls().
	cmd := exec.Command(bash(t), "setup.sh",
		"--non-interactive",
		"--config", cfgFile,
		"--pack", h.pack,
		"--pub", h.pub,
		"--bin", binDir,
		"--site", "fixture-site:80",
		"--skip-preflight",
		"--skip-health-check",
		"--unverified",
	)
	cmd.Env = append(os.Environ(), append(h.env,
		"WEA_TELEGRAM_BOT_TOKEN=fixture-bot-token-not-real",
	)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("setup.sh --non-interactive failed: %v\n%s", err, out)
	}

	// Secret must never be echoed to stdout/stderr.
	if strings.Contains(string(out), "fixture-bot-token-not-real") {
		t.Error("setup.sh leaked WEA_TELEGRAM_BOT_TOKEN in output")
	}

	// Generated agent.json must pass internal/agent.LoadConfig strictly!
	agentCfgPath := h.path("etc/wea-agent/agent.json")
	loaded, err := agent.LoadConfig(agentCfgPath)
	if err != nil {
		t.Fatalf("agent.LoadConfig(%s) failed: %v\ncontent:\n%s", agentCfgPath, err, h.file("etc/wea-agent/agent.json"))
	}
	if loaded.Host != packHost {
		t.Errorf("agent.json host = %q, want %q", loaded.Host, packHost)
	}
	if len(loaded.Sites) != 1 || len(loaded.Sites[0].Probes) != 1 || loaded.Sites[0].Probes[0] != "http://127.0.0.1:80/" {
		t.Errorf("agent.json sites/probes = %+v, want loopback probe http://127.0.0.1:80/", loaded.Sites)
	}

	// notify.env must exist, be restricted (0600 or 0640), and hold configured keys.
	envPath := h.path("etc/wea-agent/notify.env")
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("notify.env missing: %v", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 && mode != 0o640 {
		t.Errorf("notify.env mode = %o, want 0600 or 0640", mode)
	}
	notifyEnv := envFile(h.file("etc/wea-agent/notify.env"))
	if notifyEnv["WEA_TELEGRAM_CHAT_ID"] != "-100123456" || notifyEnv["WEA_TELEGRAM_ALLOW_USER_IDS"] != "42,99" ||
		notifyEnv["WEA_TELEGRAM_BOT_TOKEN"] != "fixture-bot-token-not-real" || notifyEnv["WEA_OLLAMA_MODEL"] != "qwen2.5-coder:7b" {
		t.Errorf("notify.env values mismatch: %v", notifyEnv)
	}

	// Verify integrity.json was recorded.
	if _, err := os.Stat(h.path("var/lib/wea-agent/integrity.json")); err != nil {
		t.Errorf("integrity.json was not written by setup.sh: %v", err)
	}

	// Verify ordered startup: wea-agent.service restarted BEFORE wea-notify.service.
	calls := h.calls()
	agentStart := strings.Index(calls, "systemctl restart wea-agent.service")
	notifyStart := strings.Index(calls, "systemctl restart wea-notify.service")
	if agentStart < 0 || notifyStart < 0 || notifyStart < agentStart {
		t.Errorf("wea-notify must start after wea-agent; systemctl calls:\n%s", calls)
	}
}

// S-48: the bot token and the Ollama key reach notify.env without being on
// the command line of any program setup.sh starts. The execve audit rule
// that install-agent.sh loads records every argv, so a secret in an argv
// ends up in the audit log. Each program the script may call to edit a
// file is wrapped here to log its argv first.
func TestSetupSecretsNeverInArgv(t *testing.T) {
	bash(t) // skips on Windows, where the Linux scripts are not run
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader, 0o644)
	binDir := t.TempDir()
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binDir+string(os.PathSeparator), "./cmd/frontdoor", "./cmd/attach", "./cmd/agent")
	buildCmd.Dir = repo
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	argvLog := filepath.Join(h.dir, "argv.log")
	wrapDir := filepath.Join(h.dir, "wrap")
	if err := os.MkdirAll(wrapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"awk", "sed", "grep", "cut", "tr", "cp", "mv", "cat", "mktemp", "chmod", "chown", "tee", "head", "tail", "sort", "env", "printf", "echo", "dd", "perl", "python3"} {
		real, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		h.write(filepath.Join(wrapDir, name), "#!/bin/sh\nprintf '%s\\n' \""+name+" $*\" >>\"$WEA_ARGV_LOG\"\nexec "+real+" \"$@\"\n", 0o755)
	}
	nginxConf := h.path("etc/nginx/sites-enabled/default")
	if err := os.MkdirAll(filepath.Dir(nginxConf), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(nginxConf, "server { listen 80; root /var/www/site; }\n", 0o644)
	cfgFile := filepath.Join(h.dir, "wizard.conf")
	h.write(cfgFile, "HOST="+packHost+"\nMAP=80:18080\nWEA_OLLAMA_MODEL=fixture-model\n", 0o600)

	const token, key = "fixture-bot-token-not-real", "fixture-ollama-key-not-real"
	env := []string{}
	for _, e := range h.env {
		if strings.HasPrefix(e, "PATH=") {
			e = "PATH=" + wrapDir + string(os.PathListSeparator) + strings.TrimPrefix(e, "PATH=")
		}
		env = append(env, e)
	}
	cmd := exec.Command(bash(t), "setup.sh", "--non-interactive", "--config", cfgFile, "--pack", h.pack, "--pub", h.pub,
		"--bin", binDir, "--site", "fixture-site:80", "--skip-preflight", "--skip-health-check", "--unverified")
	cmd.Env = append(append(os.Environ(), env...), "WEA_ARGV_LOG="+argvLog,
		"WEA_TELEGRAM_BOT_TOKEN="+token, "OLLAMA_API_KEY="+key)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("setup.sh --non-interactive failed: %v\n%s", err, out)
	}
	notifyEnv := envFile(h.file("etc/wea-agent/notify.env"))
	if notifyEnv["WEA_TELEGRAM_BOT_TOKEN"] != token || notifyEnv["OLLAMA_API_KEY"] != key {
		t.Fatalf("notify.env does not hold the secrets: %v", notifyEnv)
	}
	argv, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{token, key} {
		if strings.Contains(string(argv), secret) {
			t.Errorf("a secret was on a command line:\n%s", argv)
		}
	}
	if strings.Contains(h.calls(), token) || strings.Contains(h.calls(), key) {
		t.Errorf("a secret was on a stub's command line:\n%s", h.calls())
	}
}

// A secret with a line break would add a line of its own to notify.env.
func TestSetupRefusesSecretWithLineBreak(t *testing.T) {
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader, 0o644)
	cmd := exec.Command(bash(t), "setup.sh", "--non-interactive", "--pack", h.pack, "--pub", h.pub,
		"--bin", binaries(t), "--map", "80:18080", "--skip-preflight", "--skip-health-check", "--unverified")
	cmd.Env = append(append(os.Environ(), h.env...), "WEA_TELEGRAM_BOT_TOKEN=abc\nWEA_EXTRA=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "line break") {
		t.Fatalf("setup.sh accepted a secret with a line break: %v\n%s", err, out)
	}
	if strings.Contains(h.file("etc/wea-agent/notify.env"), "WEA_EXTRA") {
		t.Error("notify.env got the injected line")
	}
}
