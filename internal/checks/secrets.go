package checks

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"

	cases "web-edge-agent/internal/case"
)

// secretNames are file names that hold a private key or a credential.
var secretNames = map[string]bool{
	".env": true, ".htpasswd": true, ".netrc": true, ".pgpass": true, ".my.cnf": true,
	".npmrc": true, ".pypirc": true, ".git-credentials": true, ".dockercfg": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"credentials": true, "credentials.json": true, "credentials.xml": true,
	"secrets.json": true, "secrets.yml": true, "secrets.yaml": true,
}

var secretExt = map[string]bool{
	".key": true, ".pfx": true, ".p12": true, ".jks": true, ".keystore": true, ".ppk": true, ".kdbx": true,
}

// IsSecretName reports whether a file name is that of a private key or a
// credential file.
func IsSecretName(name string) bool {
	n := strings.ToLower(name)
	return secretNames[n] || strings.HasPrefix(n, ".env.") || secretExt[path.Ext(n)]
}

// keyHeader matches the first line of a PEM private key of any type. The
// dashes are added here so that this source file holds no such line itself
// and a secret scanner does not flag the detector.
var keyHeader = regexp.MustCompile(strings.Repeat("-", 5) + `BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY` + strings.Repeat("-", 5))

const (
	scanChunk   = 64 << 10
	scanOverlap = 96
)

// hasKeyHeader reports whether the stream contains a private-key header. It
// returns one bit. The bytes read are not kept.
func hasKeyHeader(r io.Reader) (bool, error) {
	buf := make([]byte, scanOverlap+scanChunk)
	kept := 0
	for {
		n, err := r.Read(buf[kept:])
		end := kept + n
		if n > 0 && keyHeader.Match(buf[:end]) {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if end > scanOverlap {
			copy(buf, buf[end-scanOverlap:end])
			kept = scanOverlap
		} else {
			kept = end
		}
	}
}

// Secrets looks under one site root for a private key or credential file,
// and for any file that contains a private-key header. A finding names the
// path. The secret value and the file contents are never put in a finding,
// so they cannot reach Telegram or the model.
type Secrets struct {
	Site string
	Root fs.FS
	// Limits bound one pass: the scan reads the first Limits.MaxScan bytes
	// of each file. Cursor, when set, carries a pass that stopped at its
	// budget on to the next one.
	Limits Limits
	Cursor *Cursor
	// Scanned, when set, receives the count of files this pass read only
	// in part, and whether the pass reached the end of the tree.
	Scanned func(partly int, complete bool)
}

func (c Secrets) Name() string { return RuleSecretFile }

func (c Secrets) Run() ([]Finding, error) {
	var out []Finding
	p := newPass(c.Limits)
	partly := 0
	complete, err := walk(c.Root, p, c.Cursor, func(name string, d fs.DirEntry) error {
		f := Finding{Unit: c.Site, State: cases.Open, Action: cases.AlertOnly, Path: name}
		if IsSecretName(d.Name()) {
			f.Rule = RuleSecretFile
			f.Reason = "A private key or a credential file is under the site. The value is not sent."
		} else {
			file, err := openRegular(c.Root, name)
			if err != nil {
				if swapped(name, err) {
					return nil
				}
				return err
			}
			info, serr := file.Stat()
			large := serr == nil && info.Size() > p.lim.MaxScan
			found, err := hasKeyHeader(io.LimitReader(p.reader(file), p.lim.MaxScan))
			file.Close()
			if large || errors.Is(err, errSlow) {
				partly++
			}
			if errors.Is(err, errSlow) {
				return nil
			}
			if err != nil {
				if swapped(name, err) {
					return nil
				}
				return err
			}
			if !found {
				return nil
			}
			f.Rule = RuleKeyHeader
			f.Reason = "A file the site can serve contains a private-key header. The contents are not sent."
		}
		f.Key = key(f.Rule, c.Site, name)
		out = append(out, f)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if c.Scanned != nil {
		c.Scanned(partly, complete)
	}
	return out, nil
}
