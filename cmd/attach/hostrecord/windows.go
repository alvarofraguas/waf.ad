package hostrecord

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/attach"
)

// commandTime bounds the two read-only commands of ReadHost together.
const commandTime = 30 * time.Second

// Output runs a command that only reads the host and returns what it
// printed.
type Output func(ctx context.Context, argv []string) (string, error)

func parsePort(text string) (uint16, error) {
	n, err := strconv.ParseUint(text, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != text {
		return 0, fmt.Errorf("port %q is not a number from 1 to 65535", text)
	}
	return uint16(n), nil
}

// ProgramPath resolves the programs the plans name to their fixed places
// under the Windows directory. Nothing is looked up on the search path.
func ProgramPath(getenv func(string) string, name string) (string, error) {
	root := strings.TrimRight(getenv("SystemRoot"), `\`)
	if len(root) < 3 || root[1] != ':' || root[2] != '\\' || strings.ContainsAny(root, "\"\r\n\x00") {
		return "", fmt.Errorf("SystemRoot %q is not a Windows directory", root)
	}
	switch name {
	case attach.AppCmd:
		return root + `\System32\inetsrv\appcmd.exe`, nil
	case attach.Netsh:
		return root + `\System32\netsh.exe`, nil
	case ScExe:
		return root + `\System32\sc.exe`, nil
	case attach.Netstat:
		// Read only: the supervisor's bypass limit reads the connection
		// table with it.
		return root + `\System32\netstat.exe`, nil
	}
	return "", fmt.Errorf("program %q is not one this command runs", name)
}

// checkSite applies the record's site name rule before the name is used as
// an argument.
func checkSite(site string) error {
	probe := attach.WindowsRecord{Site: site, Bindings: []attach.SiteBinding{{Protocol: "http", Info: "*:80:"}}}
	return probe.Check()
}

// ParseSite reads the output of "appcmd list site NAME /config /xml" and
// returns the site's name as the host spells it and its bindings in the
// order the configuration lists them.
func ParseSite(data []byte, site string) (string, []attach.SiteBinding, error) {
	var doc struct {
		Sites []struct {
			Name string `xml:"SITE.NAME,attr"`
			Site *struct {
				Name     string `xml:"name,attr"`
				Bindings []struct {
					Protocol string `xml:"protocol,attr"`
					Info     string `xml:"bindingInformation,attr"`
					SSLFlags string `xml:"sslFlags,attr"`
				} `xml:"bindings>binding"`
			} `xml:"site"`
		} `xml:"SITE"`
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if err := xml.Unmarshal(data, &doc); err != nil {
		return "", nil, fmt.Errorf("appcmd output is not the expected XML: %w", err)
	}
	if len(doc.Sites) != 1 || doc.Sites[0].Site == nil {
		return "", nil, fmt.Errorf("appcmd listed %d sites with configuration, expected the one site %q", len(doc.Sites), site)
	}
	found := doc.Sites[0]
	if !strings.EqualFold(found.Name, site) || found.Site.Name != found.Name {
		return "", nil, fmt.Errorf("appcmd listed site %q, expected %q", found.Name, site)
	}
	var out []attach.SiteBinding
	for _, b := range found.Site.Bindings {
		flags := 0
		if b.SSLFlags != "" {
			n, err := strconv.Atoi(b.SSLFlags)
			if err != nil {
				return "", nil, fmt.Errorf("binding %q: sslFlags %q is not a number", b.Info, b.SSLFlags)
			}
			flags = n
		}
		out = append(out, attach.SiteBinding{Protocol: b.Protocol, Info: b.Info, SSLFlags: flags})
	}
	if len(out) == 0 {
		return "", nil, fmt.Errorf("site %q has no binding in the appcmd output", found.Name)
	}
	return found.Name, out, nil
}

// ParseSSLCerts reads the output of "netsh http show sslcert" and returns
// the bindings keyed by address and port. Bindings keyed by host name or by
// the central certificate store are a different HTTP.sys record; they are
// not part of the record, and a site binding that uses one is refused by the
// record's own check (sslFlags).
//
// The labels are the English ones. On a host that prints other labels no
// binding is found, and Build then refuses an https site.
func ParseSSLCerts(text string) ([]attach.SSLCert, error) {
	var out []attach.SSLCert
	var cur *attach.SSLCert
	finish := func() error {
		if cur == nil {
			return nil
		}
		if cur.CertHash == "" || cur.AppID == "" || cur.Store == "" {
			return fmt.Errorf("netsh output: the binding for %s lacks a certificate hash, an application id, or a store name", cur.IPPort)
		}
		out = append(out, *cur)
		cur = nil
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimRight(line, "\r"), " : ")
		if !ok {
			continue
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		switch key {
		case "ip:port":
			if err := finish(); err != nil {
				return nil, err
			}
			ap, err := netip.ParseAddrPort(value)
			if err != nil {
				return nil, fmt.Errorf("netsh output: IP:port %q", value)
			}
			cur = &attach.SSLCert{IPPort: ap.String()}
		case "hostname:port", "central certificate store":
			// Another kind of binding starts here.
			if err := finish(); err != nil {
				return nil, err
			}
		case "certificate hash":
			if cur != nil {
				cur.CertHash = strings.ToLower(value)
			}
		case "application id":
			if cur != nil {
				cur.AppID = value
			}
		case "certificate store name":
			if cur != nil {
				cur.Store = value
			}
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return out, nil
}

// BindingPort is the port of a web binding and whether its address is
// loopback.
func BindingPort(info string) (port uint16, loopback bool, err error) {
	parts := strings.Split(info, ":")
	if len(parts) < 3 {
		return 0, false, fmt.Errorf("binding %q", info)
	}
	port, err = parsePort(parts[len(parts)-2])
	if err != nil {
		return 0, false, fmt.Errorf("binding %q: %w", info, err)
	}
	addr := strings.Trim(strings.Join(parts[:len(parts)-2], ":"), "[]")
	if a, err := netip.ParseAddr(addr); err == nil && a.IsLoopback() {
		loopback = true
	}
	return port, loopback, nil
}

// ReadHost builds the record of the site as the host has it now.
func ReadHost(ctx context.Context, output Output, getenv func(string) string, site string) (attach.WindowsRecord, error) {
	var rec attach.WindowsRecord
	if err := checkSite(site); err != nil {
		return rec, err
	}
	appcmd, err := ProgramPath(getenv, attach.AppCmd)
	if err != nil {
		return rec, err
	}
	netsh, err := ProgramPath(getenv, attach.Netsh)
	if err != nil {
		return rec, err
	}
	ctx, cancel := context.WithTimeout(ctx, commandTime)
	defer cancel()
	siteXML, err := output(ctx, []string{appcmd, "list", "site", site, "/config", "/xml"})
	if noSite(siteXML) {
		// appcmd answered and listed nothing: the site is not there.
		return rec, fmt.Errorf("site %q is not on the host: %w", site, fs.ErrNotExist)
	}
	if err != nil {
		return rec, fmt.Errorf("appcmd list site: %w", err)
	}
	certText, err := output(ctx, []string{netsh, "http", "show", "sslcert"})
	if err != nil {
		return rec, fmt.Errorf("netsh http show sslcert: %w", err)
	}
	return Build([]byte(siteXML), certText, site)
}

// noSite reports whether text is appcmd's XML answer with no site in it.
func noSite(text string) bool {
	var doc struct {
		XMLName xml.Name   `xml:"appcmd"`
		Sites   []struct{} `xml:"SITE"`
	}
	data := bytes.TrimPrefix([]byte(text), []byte("\xef\xbb\xbf"))
	return xml.Unmarshal(data, &doc) == nil && len(doc.Sites) == 0
}

// Build makes the record from the output of the two commands.
func Build(siteXML []byte, certText, site string) (attach.WindowsRecord, error) {
	name, bindings, err := ParseSite(siteXML, site)
	if err != nil {
		return attach.WindowsRecord{}, err
	}
	certs, err := ParseSSLCerts(certText)
	if err != nil {
		return attach.WindowsRecord{}, err
	}
	return attach.WindowsRecord{Site: name, Bindings: bindings, SSLCerts: certs}, nil
}

// CheckRecorded is the check of a record that is about to be relied on: the
// package's own check, and every https binding must have a certificate
// binding on its port. Without the second, a move would leave the site with
// no certificate on loopback.
func CheckRecorded(rec attach.WindowsRecord) error {
	if err := rec.Check(); err != nil {
		return err
	}
	certPorts := map[uint16]bool{}
	for _, c := range rec.SSLCerts {
		certPorts[netip.MustParseAddrPort(c.IPPort).Port()] = true
	}
	for _, b := range rec.Bindings {
		if b.Protocol != "https" {
			continue
		}
		port, _, err := BindingPort(b.Info)
		if err != nil {
			return err
		}
		if !certPorts[port] {
			return fmt.Errorf("%w: https binding %q has no HTTP.sys certificate binding on port %d in the netsh output (the parser reads the English labels)",
				attach.ErrNotAttachable, b.Info, port)
		}
	}
	return nil
}

// Load reads a record file written by "attach record" and checks it.
func Load(path string) (attach.WindowsRecord, error) {
	var rec attach.WindowsRecord
	data, err := readBounded(path)
	if err != nil {
		return rec, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return rec, fmt.Errorf("%s: %w", path, err)
	}
	if err := CheckRecorded(rec); err != nil {
		return rec, fmt.Errorf("%s: %w", path, err)
	}
	return rec, nil
}

// MovePath is the file beside the record that says which loopback port each
// public port moved to. It exists while the host is attached; detach and the
// supervisor read it.
func MovePath(recordPath string) string { return recordPath + ".move" }

type moveFile struct {
	Ports map[string]uint16 `json:"ports"`
}

// EncodeMove is the content of the move file.
func EncodeMove(ports map[uint16]uint16) []byte {
	m := moveFile{Ports: map[string]uint16{}}
	for from, to := range ports {
		m.Ports[strconv.Itoa(int(from))] = to
	}
	data, _ := json.MarshalIndent(m, "", "  ")
	return append(data, '\n')
}

// LoadMove reads the move file beside the record. The error is
// fs.ErrNotExist while the host is not attached.
func LoadMove(recordPath string) (map[uint16]uint16, error) {
	data, err := readBounded(MovePath(recordPath))
	if err != nil {
		return nil, err
	}
	var m moveFile
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", MovePath(recordPath), err)
	}
	out := map[uint16]uint16{}
	for from, to := range m.Ports {
		p, err := parsePort(from)
		if err != nil || to == 0 {
			return nil, fmt.Errorf("%s: port map %q to %d", MovePath(recordPath), from, to)
		}
		out[p] = to
	}
	return out, nil
}
