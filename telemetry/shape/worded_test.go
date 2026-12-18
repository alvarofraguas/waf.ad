package shape

import "testing"

// A path or an address is worth recording for a word that says more than
// where a site keeps its files, and the shape says so as the value does.
func TestWordedIsNotTheLayoutOfASite(t *testing.T) {
	v := NewVocabulary(nil)
	for value, want := range map[string]bool{
		"/lib/jquery/jquery.min.js":            false,
		"/private/reports/2024/q3.pdf":         false,
		"/dev/docs/api":                        false,
		"/root/index.html":                     false,
		"/downloads/report.old":                false,
		"/tmp/a":                               false,
		"/opt/a":                               false,
		"/run/a":                               false,
		"/srv/a":                               false,
		"/sys/a":                               false,
		"/bin/a":                               false,
		"/usr/local/lib/site.js":               false,
		"/var/log/":                            false,
		"http://localhost:3000/lib/app.js":     false,
		"http://localhost:3000":                false,
		"https://www.fixture.example/a.old":    false,
		"http://192.168.1.1/admin":             false,
		"http://127.0.0.1:8080/":               false,
		"https://192.168.1.1:8443/a/b":         false,
		"http://10.0.0.1":                      false,
		"http://2130706433/":                   false,
		"/bin/sh/a":                            false,
		"/etc/passwd/a":                        false,
		"/bin/sh":                              true,
		"/bin/bash":                            true,
		"/usr/bin/bash":                        true,
		"/etc/passwd/":                         true,
		"/etc/shadow/":                         true,
		"/bin/sh/":                             true,
		"http://192.168.1.1/a?":                true,
		"/files/boot.ini":                      true,
		"/etc/passwd":                          true,
		"/proc/self/environ":                   true,
		"/a/../../etc/hosts":                   true,
		"/a/../private/a":                      true,
		`..\windows\a`:                         true,
		"/files/.env":                          true,
		"/a?next=http://localhost/a":           true,
		"http://localhost:3000/files/boot.ini": true,
		"file://localhost/a":                   true,
	} {
		var buf [Max]byte
		sh, dense, worded, _ := OfWorded(buf[:0], []byte(value), v)
		if worded != want {
			t.Errorf("%q (%s): worded %v, want %v", value, sh, worded, want)
		}
		if worded && !dense {
			t.Errorf("%q: worded and not dense", value)
		}
		if got := Worded(sh, v); got != worded {
			t.Errorf("%q: the shape %s is worded %v, the value %v", value, sh, got, worded)
		}
	}
}
