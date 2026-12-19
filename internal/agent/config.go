// Package agent is the root half of cmd/agent (SPEC.md sections 4 and 5).
// It reads the front door's hit queue, opens and keeps cases, runs the
// scheduled checks and the database audit readers, applies the signed pack
// (front door copy, egress plan), and talks to the unprivileged notifier over
// one local socket with the fixed protocol of package wire.
//
// The agent never parses HTTP and makes no network call. What it asks of a
// front door goes through that front door's local, root-only operator
// entry: remove one reject_auth after the operator's button, and refuse or
// admit one source as the front door's part of a block_ip. It runs the
// containment actions the signed pack arms (contain.go) by itself, and only
// for a signal from a source the trust table lets trigger them. It
// holds no bot token and no model key. Every program it starts is a fixed
// argument list built from operating-system values and typed pack fields,
// never a shell line. It installs no audit feed, no audit log and no
// database engine.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/posture"
)

// Files the agent keeps in its directory.
const (
	FilePublicKey = "signing.pub"   // operator public key, installed with the agent
	FilePackState = "pack.state"    // keyring and the pack in force (internal/pack)
	FilePack      = "host.pack"     // the pack in force, as it was signed
	FileCases     = "cases.json"    // cases, cursors and duplicate windows
	FileHost      = "host.json"     // the host record
	FileBaseline  = "baseline.json" // first-start script hashes and persistence items
	FileRun       = "run.json"      // heartbeat of "agent run", for "agent status"
	FileSocket    = "notify.sock"   // Linux: the notifier's socket
	DirQuarantine = "quarantine"    // quarantined files, for root only
	fileLock      = "pack.lock"
)

// DefaultPipe is the Windows pipe name when the configuration names none.
const DefaultPipe = `\\.\pipe\wea-agent`

// Config is the host wiring given with -config. It names where things are on
// this host. Everything an operator chooses (arming, thresholds, allowlists,
// the unit map) is in the signed pack and nowhere else.
type Config struct {
	// Host is the name the pack's site part is for.
	Host string `json:"host"`
	// NotifierGroup owns the socket on Linux. Empty leaves the group alone.
	NotifierGroup string `json:"notifier_group,omitempty"`
	// NotifierSID is the Windows account allowed on the pipe besides SYSTEM,
	// as a SID or an SDDL alias. It is required on Windows: with none the
	// agent does not open the pipes.
	NotifierSID string `json:"notifier_sid,omitempty"`
	// Pipe is the Windows pipe name. Empty means DefaultPipe.
	Pipe  string `json:"pipe,omitempty"`
	Sites []Site `json:"sites"`
	// FrontDoorPack is where the front door reads its pack. Empty means the
	// agent does not copy the pack anywhere.
	FrontDoorPack string `json:"front_door_pack,omitempty"`
	// FrontDoorGroup is the Linux group that may read that file.
	FrontDoorGroup string `json:"front_door_group,omitempty"`
	// SupervisorLog is the file "attach supervise -log" writes. Empty on
	// Linux means the journal of wea-attach.service is read instead.
	SupervisorLog string `json:"supervisor_log,omitempty"`
	// AttachRecords are the files "attach" recorded, for the scheduled
	// attachment check. Linux: the one file of "attach attach -record",
	// the redirect rule as the host listed it. Windows: the record file of
	// "attach record" of each attached site; the move file beside it says
	// whether the site is attached. The agent only reads them.
	AttachRecords []string `json:"attach_records,omitempty"`
	// HostRoot is the root the persistence check walks. Empty means "/" on
	// Linux and the system drive on Windows.
	HostRoot string `json:"host_root,omitempty"`
	// ChecksEverySeconds is the interval of the scheduled checks. Zero means
	// the default of internal/checks.
	ChecksEverySeconds int `json:"checks_every_seconds,omitempty"`
	// DigestMinutes is the digest window: how long the contained hits of
	// one source are gathered into one message. Zero means 10 minutes.
	DigestMinutes int `json:"digest_minutes,omitempty"`
	// ExecFeed is the audit log the exec feed already writes on this host
	// (Linux: the auditd log). The agent only reads it. Empty means the
	// shell, new-file and connection signals are not read.
	// On Windows the feed is the Sysmon log and needs no path; this field
	// is not read there.
	ExecFeed string `json:"exec_feed,omitempty"`
	// SysmonConfigSHA256 is the hex SHA-256 of the Sysmon configuration the
	// operator loaded on this Windows host ("agent sysmon-config" writes the
	// file and prints the value). The exec-feed check compares it with the
	// hash Sysmon reports. Empty means the check only requires that some
	// configuration is loaded.
	SysmonConfigSHA256 string `json:"sysmon_config_sha256,omitempty"`
	// PackSignatures is how many different accepted operator keys must sign
	// both parts of a new pack (packsign sign, then packsign cosign) before
	// it takes force on this host. Zero means 1, one operator, as before.
	// The pack in force keeps enforcing whatever the number; a number above
	// the keys accepted refuses every new pack until enough are accepted,
	// and one needs_help case says so. It is host wiring, not a pack entry:
	// a pack cannot lower the number of signatures it needs.
	PackSignatures int `json:"pack_signatures,omitempty"`
}

// Site is one mapped site on this host.
type Site struct {
	// Name is the site's key in the pack's unit map.
	Name string `json:"name"`
	// Port is the public web port. It names the front door instance.
	Port uint16 `json:"port"`
	// HitQueue is the hit queue file of that front door.
	HitQueue string `json:"hit_queue"`
	// Ring is the ring file of that front door, for the request-rate
	// measurement. Empty means the file "ring" beside the hit queue.
	Ring string `json:"ring,omitempty"`
	// Root is the directory the site is served from. Empty skips the script
	// hash and secret file checks for this site.
	Root string `json:"root,omitempty"`

	// The fields below say where the site's parts are for the posture scan
	// (internal/posture) and the code fixes of SPEC.md section 11.1. They
	// are wiring, not choices: what may be fixed is in the signed pack.

	// DocRoot is the served directory, relative to Root with forward
	// slashes. Empty means Root itself is served.
	DocRoot string `json:"doc_root,omitempty"`
	// URLBase is the URL path DocRoot is served at. Empty means "/".
	URLBase string `json:"url_base,omitempty"`
	// Configs are the server configuration files of the site.
	Configs []SiteConfig `json:"configs,omitempty"`
	// Service is the unit to reload after an edit of a configuration file
	// found under Root by name.
	Service string `json:"service,omitempty"`
	// WebUser is the account the web server or the application runs as on
	// Linux. WebSIDs are its SIDs or SDDL aliases on Windows.
	WebUser string   `json:"web_user,omitempty"`
	WebSIDs []string `json:"web_sids,omitempty"`
	// HTTPS is true when the site is served over TLS.
	HTTPS bool `json:"https,omitempty"`
	// TLSKey is the private key file the site is served with on Linux. The
	// posture scan reports it when the web account can read it.
	TLSKey string `json:"tls_key,omitempty"`
	// Probes are plain-HTTP loopback addresses of the site's own server.
	// The first is its health probe; the others are the recorded benign
	// requests replayed after a code fix. The notifier requests them; the
	// agent never does.
	Probes []string `json:"probes,omitempty"`
}

// SiteConfig is one server configuration file of a site.
type SiteConfig struct {
	// Kind is a configuration kind of internal/posture: nginx, apache, iis,
	// tomcat_server, tomcat_web, tomcat_users, php_ini, dotenv,
	// django_settings or node_package.
	Kind string `json:"kind"`
	Path string `json:"path"`
	// Service is the unit to reload after an edit of this file.
	Service string `json:"service,omitempty"`
}

var configKinds = map[posture.ConfigKind]bool{
	posture.ConfigNginx: true, posture.ConfigApache: true, posture.ConfigIIS: true,
	posture.ConfigTomcatServer: true, posture.ConfigTomcatWeb: true, posture.ConfigTomcatUsers: true,
	posture.ConfigPHP: true, posture.ConfigDotenv: true, posture.ConfigDjango: true, posture.ConfigNode: true,
}

var serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@ ._-]{0,200}$`)

// checkWiring checks the posture and code-fix wiring of one site.
func (s Site) checkWiring() error {
	if s.DocRoot != "" && (filepath.IsAbs(s.DocRoot) || strings.HasPrefix(s.DocRoot, "/") || strings.Contains("/"+filepath.ToSlash(s.DocRoot)+"/", "/../")) {
		return fmt.Errorf("site %s: doc_root must be a path below root", s.Name)
	}
	if s.URLBase != "" && !strings.HasPrefix(s.URLBase, "/") {
		return fmt.Errorf("site %s: url_base must start with /", s.Name)
	}
	if s.TLSKey != "" && !filepath.IsAbs(s.TLSKey) {
		return fmt.Errorf("site %s: tls_key must be an absolute path", s.Name)
	}
	if len(s.Configs) > 64 || len(s.WebSIDs) > 16 || len(s.Probes) > wire.MaxProbes {
		return fmt.Errorf("site %s: too many configs, web_sids or probes", s.Name)
	}
	services := []string{s.Service}
	for _, c := range s.Configs {
		if !configKinds[posture.ConfigKind(c.Kind)] || !filepath.IsAbs(c.Path) {
			return fmt.Errorf("site %s: a config needs a known kind and an absolute path", s.Name)
		}
		services = append(services, c.Service)
	}
	for _, name := range services {
		if name != "" && !serviceRE.MatchString(name) {
			return fmt.Errorf("site %s: service name %q is malformed", s.Name, name)
		}
	}
	if s.WebUser != "" && !groupRE.MatchString(s.WebUser) {
		return fmt.Errorf("site %s: web_user is malformed", s.Name)
	}
	for _, sid := range s.WebSIDs {
		if !sidRE.MatchString(sid) {
			return fmt.Errorf("site %s: web_sids holds a value that is not a SID or an SDDL alias", s.Name)
		}
	}
	for _, u := range s.Probes {
		if !wire.LoopbackURL(u) {
			return fmt.Errorf("site %s: probe %q is not plain HTTP on the loopback interface", s.Name, u)
		}
	}
	return nil
}

var (
	hostRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	siteRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	groupRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)
	sidRE    = regexp.MustCompile(`^(S-1(-[0-9]{1,10}){1,14}|[A-Z]{2})$`)
	sha256RE = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	unitRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,200}\.service$`)
)

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// LoadConfig reads and checks the configuration file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := decodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) check() error {
	if !hostRE.MatchString(c.Host) {
		return errors.New("host is missing or not a host name")
	}
	if c.NotifierGroup != "" && !groupRE.MatchString(c.NotifierGroup) || c.FrontDoorGroup != "" && !groupRE.MatchString(c.FrontDoorGroup) {
		return errors.New("a group name is malformed")
	}
	if c.NotifierSID != "" && !sidRE.MatchString(c.NotifierSID) {
		return errors.New("notifier_sid is not a SID or a two-letter SDDL alias")
	}
	if c.ChecksEverySeconds < 0 {
		return errors.New("checks_every_seconds is negative")
	}
	if c.DigestMinutes < 0 || c.DigestMinutes > 24*60 {
		return errors.New("digest_minutes is negative or longer than a day")
	}
	if c.PackSignatures < 0 || c.PackSignatures > pack.MaxRuleThreshold {
		return fmt.Errorf("pack_signatures is outside 0..%d", pack.MaxRuleThreshold)
	}
	if c.SysmonConfigSHA256 != "" && !sha256RE.MatchString(c.SysmonConfigSHA256) {
		return errors.New("sysmon_config_sha256 is not a hex SHA-256")
	}
	if len(c.AttachRecords) > 64 {
		return errors.New("too many attach_records")
	}
	for _, p := range append([]string{c.FrontDoorPack, c.SupervisorLog, c.HostRoot, c.ExecFeed}, c.AttachRecords...) {
		if p != "" && !filepath.IsAbs(p) {
			return fmt.Errorf("%q is not an absolute path", p)
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Sites {
		if !siteRE.MatchString(s.Name) || seen[s.Name] {
			return fmt.Errorf("site name %q is malformed or repeated", s.Name)
		}
		seen[s.Name] = true
		if s.Port == 0 {
			return fmt.Errorf("site %s: port is missing", s.Name)
		}
		if !filepath.IsAbs(s.HitQueue) || s.Root != "" && !filepath.IsAbs(s.Root) || s.Ring != "" && !filepath.IsAbs(s.Ring) {
			return fmt.Errorf("site %s: hit_queue, ring and root must be absolute paths", s.Name)
		}
		if err := s.checkWiring(); err != nil {
			return err
		}
	}
	return nil
}

// packSignatures is the number of different operator keys that must sign
// both parts of a new pack on this host: 1 unless the configuration raises it.
func (c *Config) packSignatures() int {
	return max(c.PackSignatures, 1)
}

func (c *Config) checksEvery() time.Duration {
	return time.Duration(c.ChecksEverySeconds) * time.Second
}

// syncFile flushes a written file to the disk. A test that measures the
// agent's own cost swaps it out: how long a disk takes to sync is the
// machine's, not the agent's.
var syncFile = (*os.File).Sync

// writeFile replaces path atomically: the bytes are written beside it,
// synced, and renamed over it.
func writeFile(path string, data []byte, mode os.FileMode) error {
	return writeFileOpt(path, data, mode, true)
}

// writeFileNoSync replaces path atomically without fsync, for ephemeral status
// files rewritten every tick (run.json).
func writeFileNoSync(path string, data []byte, mode os.FileMode) error {
	return writeFileOpt(path, data, mode, false)
}

func writeFileOpt(path string, data []byte, mode os.FileMode, sync bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil && sync {
		err = syncFile(tmp)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err != nil {
		return err
	}
	// Another process may read the file while it is replaced ("agent
	// misses", "agent status"): on Windows the rename waits that out.
	return frontdoor.RenameState(tmp.Name(), path)
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'), 0o600)
}

func writeJSONNoSync(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeFileNoSync(path, append(data, '\n'), 0o600)
}

// stateSchema is the schema number of the state files this program writes
// and the highest it reads: cases.json and outbox.json carry it as "version",
// host.json, run.json and pack.state as "schema". A file without the number
// is schema 1. The number changes only when a file can no longer be read by a
// program that knows the number before it; a new field does not change it,
// because every reader of a state file ignores a field it does not know. So
// a program put back by "agent upgrade -rollback" reads what the newer one
// wrote, and only a file with a higher number is refused, by name.
//
// host.json, run.json and pack.state do not carry "schema" while the number
// is 1: the release before this one reads those files strictly and would
// refuse the new field, which would fail the health check of the upgrade to
// this release (the old program reads the new run.json) and the rollback
// from it.
const stateSchema = 1

// newerSchemaError is a state file written with a schema number this
// program does not read. The file is not damaged and is left where it is.
type newerSchemaError struct {
	path      string
	got, want int
}

func (e *newerSchemaError) Error() string {
	return fmt.Sprintf("%s was written by a newer program (schema %d; this program reads up to %d). Install that program again, or move the file away to start without it",
		e.path, e.got, e.want)
}

// checkSchema refuses a schema number above the one this program reads.
func checkSchema(path string, got int) error {
	if got > stateSchema {
		return &newerSchemaError{path: path, got: got, want: stateSchema}
	}
	return nil
}

// unreadableError is a state file that exists and cannot be used: it is
// not one JSON value of the expected shape, or what it holds cannot be
// replayed. A file that cannot be opened at all is not this error.
type unreadableError struct {
	path string
	err  error
}

func (e *unreadableError) Error() string { return e.path + ": " + e.err.Error() }
func (e *unreadableError) Unwrap() error { return e.err }

// decodeState decodes exactly one JSON value of a state file. A field this
// program does not know is ignored: a newer program wrote it.
func decodeState(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// readJSON reads a state file the agent wrote. A missing file is not an
// error; ok is false then. Unknown fields are ignored (see stateSchema). A
// file that is not the expected JSON is an *unreadableError.
func readJSON(path string, v any) (ok bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := decodeState(data, v); err != nil {
		return false, &unreadableError{path: path, err: err}
	}
	return true, nil
}

// corruptStamp is the time in the name of a state file moved aside.
const corruptStamp = "20060102T150405Z"

// setAside moves an unreadable state file out of the way as
// NAME.corrupt-<time>, so the agent starts without it and the operator still
// has the bytes. It returns the new name.
func setAside(path string, now time.Time) (string, error) {
	aside := path + ".corrupt-" + now.UTC().Format(corruptStamp)
	for n := 2; ; n++ {
		if _, err := os.Lstat(aside); errors.Is(err, os.ErrNotExist) {
			break
		}
		if n > 100 {
			return "", fmt.Errorf("%s: too many files moved aside in one second", path)
		}
		aside = fmt.Sprintf("%s.corrupt-%s.%d", path, now.UTC().Format(corruptStamp), n)
	}
	if err := os.Rename(path, aside); err != nil {
		return "", err
	}
	return aside, nil
}

var savedIDRE = regexp.MustCompile(`"(?:id|next|case_id)"\s*:\s*([0-9]{1,19})`)

// highestID returns the highest id an unreadable cases or outbox file still
// shows. The agent does not hand out an id again (a button already sent
// names a case by id), so a file that is cut short still gives the floor of
// the ids that follow it.
func highestID(path string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 64<<20))
	var top uint64
	for _, m := range savedIDRE.FindAllSubmatch(data, -1) {
		if n, err := strconv.ParseUint(string(m[1]), 10, 64); err == nil && n > top && n < 1<<62 {
			top = n
		}
	}
	return top
}
