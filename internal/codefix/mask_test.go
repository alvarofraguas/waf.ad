package codefix

import (
	"bytes"
	"strings"
	"testing"
)

// Token-shaped values are built here rather than written out, so that no
// file in the repository holds anything shaped like a live credential.
var (
	shapedCloudKey = "AKIA" + strings.Repeat("Q", 16)
	shapedPEM      = strings.Repeat("-", 5) + "BEGIN RSA PRIVATE KEY" + strings.Repeat("-", 5) +
		"\nMIIfixturefixturefixture\nfixturefixture==\n" +
		strings.Repeat("-", 5) + "END RSA PRIVATE KEY" + strings.Repeat("-", 5)
	shapedJWT = "eyJ" + strings.Repeat("a", 12) + "." + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12)
)

func TestMaskSecrets(t *testing.T) {
	for _, c := range []struct {
		name, src string
		hidden    []string
		kept      []string
	}{
		{"php variable", `$db_password = 'fixture-value-1';` + "\n", []string{"fixture-value-1"}, []string{"$db_password = '"}},
		{"php define", `define("API_KEY", "fixture-value-2");`, []string{"fixture-value-2"}, []string{"API_KEY"}},
		{"php array", `$cfg = ['password' => 'fixture-value-3', 'user' => 'shop'];`, []string{"fixture-value-3"}, []string{"'user' => 'shop'"}},
		{"python", "SECRET_KEY = 'fixture-value-4'\nDEBUG = False\n", []string{"fixture-value-4"}, []string{"DEBUG = False"}},
		{"json style", `{"client_secret": "fixture-value-5", "port": 5432}`, []string{"fixture-value-5"}, []string{`"port": 5432`}},
		{"typescript", "const apiToken: string = `fixture-value-6`;", []string{"fixture-value-6"}, []string{"const apiToken: string"}},
		{"go", `dbPassword := "fixture-value-7"`, []string{"fixture-value-7"}, []string{"dbPassword :="}},
		{"java", `private static final String PASSWORD = "fixture-value-8";`, []string{"fixture-value-8"}, []string{"private static final String"}},
		{"csharp connection string", `var c = new SqlConnection("Server=db;User Id=app;Password=fixture-value-9;");`,
			[]string{"fixture-value-9"}, []string{"Server=db;User Id=app;"}},
		{"web.config style", `<add name="Main" connectionString="Server=db;Pwd=fixture-value-10;" />`, []string{"fixture-value-10"}, []string{`<add name="Main"`}},
		{"url", `$r = new Redis('redis://cache:fixture-value-11@10.0.0.5:6379');`, []string{"fixture-value-11"}, []string{"redis://cache:", "@10.0.0.5:6379"}},
		{"ruby hash", `config = { password: "fixture-value-12", host: "db" }`, []string{"fixture-value-12"}, []string{`host: "db"`}},
		{"repeated elsewhere", "$token = 'fixture-value-13';\n// rotate fixture-value-13 in March\n", []string{"fixture-value-13"}, []string{"// rotate ", " in March"}},
		{"cloud key", "$k = '" + shapedCloudKey + "';", []string{shapedCloudKey}, []string{"$k = '"}},
		{"pem block", "$pem = <<<EOT\n" + shapedPEM + "\nEOT;\n", []string{"MIIfixture", "PRIVATE KEY"}, []string{"$pem = <<<EOT"}},
		{"jwt", "headers['Authorization'] = 'Bearer " + shapedJWT + "'", []string{shapedJWT}, []string{"Bearer "}},
		{"placeholder text already in the file", "$note = '__WEA_MASKED_1__';\n$password = 'fixture-value-14';\n", []string{"fixture-value-14"}, []string{"$note = '__WEA_MASKED_1__'"}},
	} {
		masked, m := MaskSecrets([]byte(c.src))
		if m.Count() == 0 {
			t.Errorf("%s: nothing masked", c.name)
		}
		for _, h := range c.hidden {
			if bytes.Contains(masked, []byte(h)) {
				t.Errorf("%s: %q survives in %q", c.name, h, masked)
			}
		}
		for _, k := range c.kept {
			if !bytes.Contains(masked, []byte(k)) {
				t.Errorf("%s: %q lost from %q", c.name, k, masked)
			}
		}
		if got := m.Restore(masked); string(got) != c.src {
			t.Errorf("%s: restore gave %q", c.name, got)
		}
	}
}

func TestMaskLeavesPlainCodeAlone(t *testing.T) {
	src := "<?php\n$password = $_POST['password'];\nif ($token == $expected) { echo 'ok'; }\n$id = (int) $_GET['id'];\n"
	masked, m := MaskSecrets([]byte(src))
	if m.Count() != 0 || string(masked) != src {
		t.Fatalf("%d masked: %q", m.Count(), masked)
	}
}

func TestRestoreDiff(t *testing.T) {
	src := "<?php\n$password = 'fixture-value-1';\n$id = $_GET['id'];\n$q = \"WHERE id = $id\";\n"
	masked, m := MaskSecrets([]byte(src))
	if !bytes.Contains(masked, []byte("$password = '__WEA_MASKED_1__';")) {
		t.Fatalf("masked: %q", masked)
	}
	head := "--- a/f.php\n+++ b/f.php\n@@ -2,3 +2,3 @@\n"

	ok := head + " $password = '__WEA_MASKED_1__';\n-$id = $_GET['id'];\n+$id = (int) $_GET['id'];\n $q = \"WHERE id = $id\";\n"
	got, err := m.RestoreDiff([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte(" $password = 'fixture-value-1';\n")) || bytes.Contains(got, []byte(placeholderStem)) {
		t.Fatalf("restored diff: %q", got)
	}
	p, err := Validate(textFile(src), got, roomy)
	if err != nil || !strings.Contains(string(p.Result), "$password = 'fixture-value-1';\n$id = (int) $_GET['id'];\n") {
		t.Fatalf("restored diff does not apply to the real file: %v", err)
	}

	for name, diff := range map[string]string{
		"adds a line with a masked value":    head + " $password = '__WEA_MASKED_1__';\n+echo '__WEA_MASKED_1__';\n $id = $_GET['id'];\n",
		"removes a line with a masked value": head + "-$password = '__WEA_MASKED_1__';\n $id = $_GET['id'];\n",
		"placeholder never issued":           head + " $password = '__WEA_MASKED_7__';\n-$id = $_GET['id'];\n+$id = 1;\n",
	} {
		if _, err := m.RestoreDiff([]byte(diff)); category(err) != MaskedLine {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzMaskRoundTrip(f *testing.F) {
	for _, s := range []string{
		"$password = 'abcdefgh1234';\n// abcdefgh1234\n",
		"x = '__WEA_MASKED_1__'; token = \"__WEA_MASKED\"; secret='__WEA_MASKED_'",
		"dsn: 'a://b:c@d' pwd=1; password=__WEA_MASKED_2__;",
		"api_key = '_MASKED_'; secret = '__WEA_MASKED'",
		"token='aaaaaaaa' token='aaaaaaaaa' aaaaaaaaaa", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		masked, m := MaskSecrets([]byte(src))
		if got := m.Restore(masked); string(got) != src {
			t.Fatalf("restore of %q gave %q", masked, got)
		}
	})
}
