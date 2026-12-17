package updates

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The family of a rule names the kind of attack, and a kind of attack its
// weakness ids. A family that names no weakness of a product names none.
func TestClassOf(t *testing.T) {
	for rule, want := range map[string][]string{
		"sqli.union-select":     {"CWE-89"},
		"traversal.short-name":  {"CWE-22", "CWE-23", "CWE-36"},
		"traversal.rooted-file": {"CWE-22", "CWE-23", "CWE-36"},
		"request.path-dots":     {"CWE-22", "CWE-23", "CWE-36"},
		"xxe.external-entity":   {"CWE-611"},
		"cmdi.pipe":             {"CWE-77", "CWE-78"},
		"auto.cmdi-fixture":     {"CWE-77", "CWE-78"},
		"auto.sqli.fixture":     {"CWE-89"},
		"deser.java":            {"CWE-502"},
		"ssrf.metadata":         {"CWE-918"},
		"xss.script":            {"CWE-79", "CWE-80"},
		"ssti.expression":       {"CWE-94", "CWE-1336"},
		"rfi.wrapper":           {"CWE-98", "CWE-829"},
		"nosql.operator":        {"CWE-943"},
		"ldap.filter":           {"CWE-90"},
		"xpath.axis":            {"CWE-643"},
	} {
		c, ok := ClassOf(rule)
		if !ok || !reflect.DeepEqual(c.CWEs, want) || c.Words == "" {
			t.Errorf("%s: %+v %v", rule, c, ok)
		}
		for _, id := range c.CWEs {
			if !ValidCWE(id) {
				t.Errorf("%s: %q is not a weakness id", rule, id)
			}
		}
	}
	for _, rule := range []string{"request.path-long", "request.charset", "scanner.agent", "webshell.name", "secretfile.env",
		"cap.request-rate", "login.abuse", "version.security-updates", "sqli", ""} {
		if c, ok := ClassOf(rule); ok && rule != "sqli" {
			t.Errorf("%q names the class %+v", rule, c)
		}
	}
	for _, name := range ClassNames() {
		if c, ok := ClassNamed(name); !ok || c.Name != name || len(c.CWEs) == 0 {
			t.Errorf("class %q: %+v", name, c)
		}
	}
}

func TestProductTable(t *testing.T) {
	for pkg, want := range map[string][]CPE{
		"nginx":                    {{"f5", "nginx"}, {"f5", "nginx_open_source"}},
		"apache2":                  {{"apache", "http_server"}},
		"httpd":                    {{"apache", "http_server"}},
		"php8.2":                   {{"php", "php"}},
		"php-fpm":                  {{"php", "php"}},
		"tomcat10":                 {{"apache", "tomcat"}},
		"nodejs":                   {{"nodejs", "node.js"}},
		"python3.11":               {{"python", "python"}},
		"postgresql-15":            {{"postgresql", "postgresql"}},
		"OpenJS.NodeJS.LTS":        {{"nodejs", "node.js"}},
		"PostgreSQL.PostgreSQL.16": {{"postgresql", "postgresql"}},
	} {
		got := CPEs(pkg)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", pkg, got)
		}
		for _, c := range got {
			if !ValidCPE(c.Vendor) || !ValidCPE(c.Product) {
				t.Errorf("%s: %+v is not a name that may be asked", pkg, c)
			}
		}
	}
	// A module or a binding has a version of its own and is no product.
	for _, pkg := range []string{"python3-requests", "php-pecl-fixture", "libapache2-mod-fixture", "nginx-mod-fixture", "glibc", "fixture-tool", ""} {
		if got := CPEs(pkg); got != nil {
			t.Errorf("%q is the product %v", pkg, got)
		}
	}
}

func TestUpstream(t *testing.T) {
	for version, want := range map[string]string{
		"2.4.71-1~deb12u1":       "2.4.71",
		"1:2.4.57-2+deb12u1":     "2.4.57",
		"1.22.1-9+deb12u1":       "1.22.1",
		"18.19.0+dfsg-6~deb12u2": "18.19.0",
		"1.1.1w-0+deb11u1":       "1.1.1w",
		"1:1.20.1-14.el9_2.1":    "1.20.1",
		"8.0.30-3.el9_2":         "8.0.30",
		"3.11.9":                 "3.11.9",
		"16.2-1":                 "16.2",
		"":                       "",
		"fixture":                "",
		"1.0;id":                 "",
		"1.0 2":                  "",
		"../1":                   "",
	} {
		if got := Upstream(version); got != want {
			t.Errorf("Upstream(%q) = %q, want %q", version, got, want)
		}
	}
}

func TestCompareUpstream(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"2.4.71", "2.4.72", -1}, {"2.4.71", "2.4.71", 0}, {"2.4.9", "2.4.10", -1}, {"2.4", "2.4.0", 0},
		{"2.5", "2.4.99", 1}, {"1.1.1w", "1.1.1k", 1}, {"1.1.1", "1.1.1a", -1}, {"9.0.0-m1", "9.0.0", -1},
		{"1.0rc1", "1.0", -1}, {"1.0-rc2", "1.0-rc1", 1}, {"10.0", "9.9", 1}, {"1.0.0", "1", 0},
	} {
		if got := CompareUpstream(c.a, c.b); got != c.want {
			t.Errorf("CompareUpstream(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareUpstream(c.b, c.a); got != -c.want {
			t.Errorf("CompareUpstream(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

// The fixture page is written by hand in the format of the NVD CVE API 2.0.
// Its ids and products are made up.
func TestNVDPage(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "nvd-cves.json"))
	if err != nil {
		t.Fatal(err)
	}
	cves, total, err := NVDPage(data)
	if err != nil || total != 9 {
		t.Fatalf("page: %d %v", total, err)
	}
	// The rejected entry and the one without an id are left out.
	if len(cves) != 7 {
		t.Fatalf("entries: %+v", cves)
	}
	server := CPE{Vendor: "apache", Product: "http_server"}
	var affected []string
	for _, c := range cves {
		if c.Affects(server, "2.4.71") {
			affected = append(affected, c.ID)
		}
	}
	// A range that ends below the version, a product that is only what
	// the vulnerable one runs on, another product and a release candidate
	// of the version do not name it.
	if want := []string{"CVE-2026-1111", "CVE-2026-2222", "CVE-2026-10002"}; !reflect.DeepEqual(affected, want) {
		t.Fatalf("affected at 2.4.71: %v", affected)
	}
	if !reflect.DeepEqual(cves[0].CWEs, []string{"CWE-22"}) || !reflect.DeepEqual(cves[1].CWEs, []string{"CWE-23"}) {
		t.Fatalf("weakness ids: %v %v", cves[0].CWEs, cves[1].CWEs)
	}
	if cves[0].Affects(server, "2.4.72") || cves[0].Affects(server, "2.3.9") || !cves[0].Affects(server, "2.4.0") {
		t.Fatal("the bounds of a range")
	}
	if cves[0].Affects(server, "2.4.71; id") || cves[0].Affects(CPE{Vendor: "apache", Product: "tomcat"}, "2.4.71") {
		t.Fatal("a version that is none, or another product")
	}
	// A product name with a quoted colon is one field.
	if r := cves[4].Ranges; len(r) != 1 || r[0].Product != `gallery\:plugin` {
		t.Fatalf("a quoted colon: %+v", r)
	}

	for _, bad := range []string{``, `{}`, `[]`, `{"format":"NVD_CVE"}`, `{"format":"other","totalResults":0,"vulnerabilities":[]}`,
		`{"format":"NVD_CVE","totalResults":0,"vulnerabilities":[{"cve":{"id":"CVE-2026-10001"}}]}`, `{"format":"NVD_CVE","totalResults":-1}`} {
		if _, _, err := NVDPage([]byte(bad)); err == nil {
			t.Errorf("%q was read as a page", bad)
		}
	}
	if cves, total, err := NVDPage([]byte(`{"format":"NVD_CVE","totalResults":0,"vulnerabilities":[]}`)); err != nil || total != 0 || len(cves) != 0 {
		t.Fatalf("an empty page: %v %d %v", cves, total, err)
	}
}
