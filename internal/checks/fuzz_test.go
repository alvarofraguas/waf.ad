package checks

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// The persistence check reads files an attacker on the host can write.

func FuzzAuthorizedKeys(f *testing.F) {
	f.Add([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID0c1EtagOLT/PANnHsB0pISZAMXRrCJWQ/t4eqhhVLo a@b\n"))
	f.Add([]byte("# comment\n\nno-pty,command=\"x y\" ssh-rsa !!!! c\n"))
	f.Add([]byte("ssh-\x00 \xff\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ids, err := AuthorizedKeys(bytes.NewReader(data))
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if !strings.HasPrefix(id, "SHA256:") && !strings.HasPrefix(id, "line:") && !strings.HasPrefix(id, "file:") {
				t.Fatalf("identity %q", id)
			}
			if seen[id] {
				t.Fatalf("identity %q listed twice", id)
			}
			seen[id] = true
		}
	})
}

func FuzzIISModules(f *testing.F) {
	f.Add([]byte(`<configuration><system.webServer><globalModules><add name="A" image="a.dll"/></globalModules></system.webServer></configuration>`))
	f.Add([]byte(`<modules><add name="B"/><remove name="B"/></modules>`))
	f.Add([]byte(`<modules><add name="C">`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ids, err := IISModules(bytes.NewReader(data))
		if err != nil {
			return
		}
		for _, id := range ids {
			if !strings.HasPrefix(id, "globalModules/") && !strings.HasPrefix(id, "modules/") {
				t.Fatalf("module %q", id)
			}
		}
	})
}

func FuzzKeyHeader(f *testing.F) {
	dashes := strings.Repeat("-", 5)
	f.Add([]byte("x"+dashes+"BEGIN EC PRIVATE KEY"+dashes), true)
	f.Add([]byte("plain text"), false)
	f.Fuzz(func(t *testing.T, data []byte, slow bool) {
		whole := keyHeader.Match(data)
		var r io.Reader = bytes.NewReader(data)
		if slow {
			r = iotest.OneByteReader(r)
		}
		got, err := hasKeyHeader(r)
		if err != nil || got != whole {
			t.Fatalf("stream scan %v (%v), whole match %v", got, err, whole)
		}
	})
}
