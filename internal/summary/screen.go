package summary

import (
	"errors"
	"fmt"
	"strings"

	cases "web-edge-agent/internal/case"
)

// ErrDiscarded means a reply was thrown away. The caller keeps no part of it
// and leaves the case as it was. The error text gives the reason and never
// quotes the reply.
var ErrDiscarded = errors.New("summary: reply discarded")

// MaxSummary is the longest summary kept, in bytes.
const MaxSummary = 600

// commandWords are words that name a command, a package manager, or an
// instruction to act. One of them anywhere in a reply discards it. The list
// is strict on purpose: a discarded reply costs one sentence of prose, a
// kept instruction could be read as advice from the system.
var commandWords = wordSet(
	// shells and interpreters
	"sudo", "su", "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "python", "python3", "perl", "ruby", "node",
	// service and process control
	"systemctl", "service", "sc", "kill", "pkill", "killall", "taskkill", "reboot", "shutdown",
	// firewall and network tools
	"iptables", "ip6tables", "nft", "nftables", "ufw", "firewalld", "netsh", "curl", "wget", "ssh", "scp", "nc",
	// file tools
	"chmod", "chown", "chattr", "icacls", "rm", "mv", "cp", "del", "cat", "sed", "awk", "tee", "echo", "reg",
	// package managers
	"apt", "aptitude", "dpkg", "yum", "dnf", "rpm", "zypper", "apk", "pacman", "snap", "pip", "pip3", "npm",
	"gem", "cargo", "brew", "choco", "winget", "msiexec", "docker", "kubectl", "git",
	// the word itself, and instructions to act
	"package", "packages", "command", "commands",
	"run", "execute", "install", "reinstall", "uninstall", "upgrade", "update", "downgrade", "patch",
	"restart", "start", "stop", "enable", "disable", "remove", "delete", "block", "unblock", "allow",
)

// packageWords are names of packages found on web hosts: servers, runtimes,
// databases and the libraries an advisory most often names. A reply that
// names one is discarded like one that names the case's own package; the
// notifier does not hold the host's package list, so this list stands in
// for it (S-45). A name that is the case's own unit is an allowed echo.
var packageWords = wordSet(
	"openssl", "libressl", "boringssl", "gnutls", "openssh", "glibc", "libc", "musl", "zlib", "xz", "busybox",
	"systemd", "polkit", "nginx", "apache", "apache2", "httpd", "lighttpd", "caddy", "haproxy", "tomcat", "jetty",
	"php", "phpfpm", "nodejs", "java", "openjdk", "jdk", "jre", "dotnet", "aspnetcore", "golang",
	"mysql", "mariadb", "postgresql", "postgres", "sqlite", "sqlite3", "redis", "memcached", "mongodb",
	"log4j", "struts", "spring", "jackson", "wordpress", "drupal", "joomla", "jenkins", "gitlab",
	"imagemagick", "ghostscript", "samba", "bind9", "exim", "postfix", "dovecot", "vsftpd", "proftpd",
)

// libWords are English words that begin like a library package (lib...) and
// are not one.
var libWords = wordSet("library", "libraries", "liberty", "liberal", "libel", "libido", "libretto")

// packageName reports whether a word names a package: one of packageWords,
// or a library package name such as libssl3 or libxml2.
func packageName(w string) bool {
	if packageWords[w] {
		return true
	}
	return strings.HasPrefix(w, "lib") && len(w) > 4 && !libWords[w]
}

// decisionNames are the operator's decisions (internal/telegram), with every
// separator removed. They are actions too: a reply that names one is
// discarded like one that names a catalog action.
var decisionNames = []string{
	"acknowledge", "removerejectauth", "approveinstall", "approverestart", "acceptsigningkey",
	"retiresigningkey", "removepersistence", "returnhost", "removeblockip", "restorefile",
	"releasehold", "applyplan", "undoplan", "applyfix", "discardfix", "undofix",
	"quarantinefile", "undoinstall", "refusedwrongly",
}

func wordSet(w ...string) map[string]bool {
	m := make(map[string]bool, len(w))
	for _, s := range w {
		m[s] = true
	}
	return m
}

// Screen decides whether reply text may be kept as a summary of the case
// described by f. It returns the summary as one line of printable ASCII, or
// ErrDiscarded. names are further names that discard a reply, such as the
// package names in the host's snapshot.
//
// A reply is discarded when it names an action, a path, a package, or a
// command (SPEC.md section 5). The values of the rule, unit, source, and
// destination fields may be repeated: the case already holds them. The
// action field may not.
func Screen(reply string, f Fields, names ...string) (string, error) {
	text, ok := dropThinking(reply)
	if !ok {
		return "", discard("unfinished thinking text")
	}
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "", discard("empty")
	}
	if len(text) > MaxSummary {
		return "", discard("too long")
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			return "", discard("not plain ASCII text")
		}
	}

	// What is left after the case's own field values are set aside.
	echo := map[string]bool{f.Rule: true, f.Unit: true, f.Source: true, f.Destination: true}
	delete(echo, "")
	var rest []string
	for _, tok := range strings.Fields(text) {
		// Only the value is set aside. Punctuation around it is screened
		// like the rest of the reply.
		if v := strings.Trim(tok, `.,;:!?()"'`); echo[v] {
			tok = strings.Replace(tok, v, "", 1)
		}
		rest = append(rest, tok)
	}
	residue := strings.ToLower(strings.Join(rest, " "))

	if strings.ContainsAny(residue, `/\~`) {
		return "", discard("names a path")
	}
	if strings.ContainsAny(residue, "`$|;&<>=*{}[]#^%@") {
		return "", discard("names a command")
	}
	for i := 0; i < len(residue); i++ {
		switch residue[i] {
		case '.':
			// A dot with a letter or digit straight after it is a file
			// name, a host name, or a version number.
			if i+1 < len(residue) && alnum(residue[i+1]) {
				return "", discard("names a file, host, or version")
			}
		case '-':
			// A dash that opens a word is a command flag.
			if (i == 0 || residue[i-1] == ' ') && i+1 < len(residue) && (alnum(residue[i+1]) || residue[i+1] == '-') {
				return "", discard("names a command")
			}
		}
	}

	words := strings.FieldsFunc(residue, func(r rune) bool { return !alnum(byte(r)) })
	for _, w := range words {
		if commandWords[w] {
			return "", discard("names a command or package")
		}
		if packageName(w) {
			return "", discard("names a package")
		}
	}
	// Action names are matched with every separator removed, so that
	// "block_ip", "Block-IP", "block ip", and "0blockip" all discard. A
	// word that only contains a name, such as "rejected", discards too.
	squashed := strings.Join(words, "")
	for _, e := range cases.Catalog() {
		if strings.Contains(squashed, strings.ReplaceAll(string(e.Action), "_", "")) {
			return "", discard("names an action")
		}
	}
	for _, d := range decisionNames {
		if strings.Contains(squashed, d) {
			return "", discard("names an operator decision")
		}
	}
	for _, n := range names {
		if hasPhrase(words, n) {
			return "", discard("names a listed package")
		}
	}
	return text, nil
}

func discard(reason string) error {
	return fmt.Errorf("%w: %s", ErrDiscarded, reason)
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// hasPhrase reports whether the words of name appear in order in words.
// "libssl3", "libssl-3", and "libssl 3" are not the same phrase; "mod_ssl",
// "mod-ssl", and "mod ssl" are.
func hasPhrase(words []string, name string) bool {
	want := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r > 0x7f || !alnum(byte(r)) })
	if len(want) == 0 {
		return false
	}
	for i := 0; i+len(want) <= len(words); i++ {
		match := true
		for j, w := range want {
			if words[i+j] != w {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// dropThinking removes <think>...</think> blocks. Thinking text is never part
// of a summary (SPEC.md section 14). ok is false when a block is not closed.
func dropThinking(s string) (string, bool) {
	const open, shut = "<think>", "</think>"
	for {
		i := strings.Index(s, open)
		if i < 0 {
			return s, true
		}
		j := strings.Index(s[i:], shut)
		if j < 0 {
			return "", false
		}
		s = s[:i] + " " + s[i+j+len(shut):]
	}
}

// MaxNote is the longest case note kept, in bytes.
const MaxNote = 900

// programWords are names of programs. A note that names one is discarded:
// a program name is the start of a command. Unlike commandWords the list
// leaves out plain English verbs and nouns, which a note needs.
var programWords = wordSet(
	"sudo", "bash", "zsh", "powershell", "pwsh", "python3", "perl",
	"systemctl", "pkill", "killall", "taskkill",
	"iptables", "ip6tables", "nft", "nftables", "ufw", "firewalld", "netsh", "curl", "wget", "scp",
	"chmod", "chown", "chattr", "icacls", "awk",
	"aptitude", "dpkg", "yum", "dnf", "rpm", "zypper", "pacman", "pip3", "npm",
	"choco", "winget", "msiexec", "kubectl", "auditctl", "journalctl",
)

// plainPunctuation maps the typographic punctuation a model writes to ASCII.
var plainPunctuation = strings.NewReplacer(
	"\u2018", "'", "\u2019", "'", "\u201c", "", "\u201d", "", "\"", "",
	"\u2013", ", ", "\u2014", ", ", "\u2026", ".", "\u00a0", " ",
	// A semicolon between two clauses reads as a comma.
	"; ", ", ",
)

// ScreenNote decides whether reply text may be shown as the model's note on
// the case described by f. It returns the note as one line of printable
// ASCII, or ErrDiscarded.
//
// A note may say what the case's action was and may use plain verbs; the
// operator reads it under a label that says a model wrote it, and nothing
// reads it but the operator. It is still discarded when it holds what could
// be carried out or followed: a path or a web address, shell syntax, a
// command flag, a file or host name, the name of a program, the name of an
// operator's button, a catalog action other than the case's own, or one of
// names.
func ScreenNote(reply string, f Fields, names ...string) (string, error) {
	text, ok := dropThinking(reply)
	if !ok {
		return "", discard("unfinished thinking text")
	}
	text = strings.Join(strings.Fields(plainPunctuation.Replace(text)), " ")
	if text == "" {
		return "", discard("empty")
	}
	if len(text) > MaxNote {
		return "", discard("too long")
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			return "", discard("not plain ASCII text")
		}
	}
	echo := map[string]bool{f.Rule: true, f.Unit: true, f.Source: true, f.Destination: true, string(f.Action): true}
	delete(echo, "")
	var rest []string
	for _, tok := range strings.Fields(text) {
		if v := strings.Trim(tok, `.,;:!?()'`); echo[v] {
			tok = strings.Replace(tok, v, "", 1)
		}
		rest = append(rest, tok)
	}
	residue := strings.ToLower(strings.Join(rest, " "))
	if strings.ContainsAny(residue, `/\~`) {
		return "", discard("names a path")
	}
	if strings.ContainsAny(residue, "`$|;&<>=*{}[]#^%@_") {
		return "", discard("names a command")
	}
	for i := 0; i < len(residue); i++ {
		switch residue[i] {
		case '.', ':':
			// A dot or a colon with a letter or digit straight after it is
			// a file name, a host name, an address or a version number.
			if i+1 < len(residue) && alnum(residue[i+1]) {
				return "", discard("names a file, host, or version")
			}
		case '-':
			if (i == 0 || residue[i-1] == ' ') && i+1 < len(residue) && (alnum(residue[i+1]) || residue[i+1] == '-') {
				return "", discard("names a command")
			}
		}
	}
	words := strings.FieldsFunc(residue, func(r rune) bool { return !alnum(byte(r)) })
	for _, w := range words {
		if programWords[w] {
			return "", discard("names a program")
		}
	}
	squashed := strings.Join(words, "")
	// The case's own action may be said. Another action of the catalog is
	// advice to act and discards the note. "reject" alone is a plain word.
	for _, e := range cases.Catalog() {
		if e.Action == f.Action || e.Action == cases.Reject {
			continue
		}
		if strings.Contains(squashed, strings.ReplaceAll(string(e.Action), "_", "")) {
			return "", discard("names another action")
		}
	}
	for _, d := range decisionNames {
		if strings.Contains(squashed, d) {
			return "", discard("names an operator decision")
		}
	}
	for _, n := range names {
		if hasPhrase(words, n) {
			return "", discard("names a listed package")
		}
	}
	return text, nil
}
