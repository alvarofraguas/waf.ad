package codefix

import (
	"strings"
	"testing"
)

// patchOf builds the patch of replacing the lines of old by the lines of
// new inside a small file, the way Validate reports it.
func patchOf(before, old, new, after string) *Patch {
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}
	result := strings.Join(append(append(split(before), split(new)...), split(after)...), "\n") + "\n"
	return &Patch{Result: []byte(result), AddedLines: split(new), RemovedLines: split(old),
		Added: len(split(new)), Removed: len(split(old))}
}

func TestRecordedFixIsTheSQLTemplate(t *testing.T) {
	p, err := Validate(ordersFile(t), fixture(t, "param.diff"), Limits{OperatorApproved: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.AddedLines) != p.Added || len(p.RemovedLines) != p.Removed || p.Removed != 2 {
		t.Fatalf("changed lines: +%d -%d, %q", p.Added, p.Removed, p.RemovedLines)
	}
	if got, ok := Recognize(PHP, p); !ok || got != TemplateSQL {
		t.Fatalf("got %q %v", got, ok)
	}
}

func TestTemplatesRecognizedByStructure(t *testing.T) {
	for _, c := range []struct {
		name string
		lang Lang
		p    *Patch
		want Template
	}{
		{"django debug", Python, patchOf("import os", "DEBUG = True", "DEBUG = False", "ALLOWED_HOSTS = []"), TemplateDebug},
		{"php ini_set", PHP, patchOf("<?php", "ini_set('display_errors', '1');", "ini_set('display_errors', '0');", ""), TemplateDebug},
		{"js debug member", JavaScript, patchOf("const cfg = {", "  debug: true,", "  debug: false,", "};"), TemplateDebug},
		{"php escape", PHP, patchOf("<?php", `echo "<p>" . $_GET['q'] . "</p>";`,
			`echo "<p>" . htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8') . "</p>";`, ""), TemplateEscape},
		{"python escape", Python, patchOf("import html", "    return '<b>' + name + '</b>'",
			"    return '<b>' + html.escape(name) + '</b>'", ""), TemplateEscape},
		{"aspx encode block", CSharp, patchOf("<div>", `<%= Request["q"] %>`, `<%: Request["q"] %>`, "</div>"), TemplateEscape},
		{"go escape", Go, patchOf("func h() {", "\tfmt.Fprint(w, name)", "\tfmt.Fprint(w, html.EscapeString(name))", "}"), TemplateEscape},
		{"python sql", Python, patchOf("def get(cur, uid):",
			`    cur.execute("SELECT name FROM users WHERE id = " + uid)`,
			`    cur.execute("SELECT name FROM users WHERE id = %s", (uid,))`, "    return cur.fetchone()"), TemplateSQL},
		{"java sql", Java, patchOf("void f() {",
			"Statement st = c.createStatement();\nResultSet rs = st.executeQuery(\"SELECT * FROM t WHERE id = \" + id);",
			"PreparedStatement st = c.prepareStatement(\"SELECT * FROM t WHERE id = ?\");\nst.setString(1, id);\nResultSet rs = st.executeQuery();", "}"), TemplateSQL},
		{"php path check", PHP, patchOf("<?php\n$name = $_GET['f'];", "",
			"$path = realpath('/srv/files/' . $name);\nif ($path === false || strpos($path, '/srv/files/') !== 0) {\n    http_response_code(404);\n    exit;\n}",
			"readfile('/srv/files/' . $name);"), TemplatePath},
		{"go path check", Go, patchOf("func serve(w http.ResponseWriter, name string) {", "",
			"\tp := filepath.Clean(filepath.Join(root, name))\n\tif !strings.HasPrefix(p, root) {\n\t\thttp.Error(w, \"not found\", http.StatusNotFound)\n\t\treturn\n\t}",
			"\thttp.ServeFile(w, r, filepath.Join(root, name))\n}"), TemplatePath},
	} {
		if got, ok := Recognize(c.lang, c.p); !ok || got != c.want {
			t.Errorf("%s: got %q %v, want %s", c.name, got, ok, c.want)
		}
	}
}

// A change that only resembles a template, or carries anything beside it, is
// not one: it waits for the operator.
func TestNearTemplatesAreNotRecognized(t *testing.T) {
	for _, c := range []struct {
		name string
		lang Lang
		p    *Patch
	}{
		{"debug turned on", Python, patchOf("", "DEBUG = False", "DEBUG = True", "")},
		{"debug and a second line", Python, patchOf("", "DEBUG = True", "DEBUG = False\nALLOWED_HOSTS = ['*']", "")},
		{"another flag", Python, patchOf("", "CSRF_CHECK = True", "CSRF_CHECK = False", "")},
		{"debug line also changed", PHP, patchOf("", "$debug = true; check_auth();", "$debug = false;", "")},
		{"spelling changed", Python, patchOf("", "DEBUG = True", "DEBUG = false", "")},
		{"escape plus other change", PHP, patchOf("", `echo $name; check_csrf();`, `echo htmlspecialchars($name);`, "")},
		{"escape of another expression", PHP, patchOf("", `echo $name;`, `echo htmlspecialchars($other);`, "")},
		{"escape with odd arguments", PHP, patchOf("", `echo $name;`, `echo htmlspecialchars($name, $flags);`, "")},
		{"not an encoder", PHP, patchOf("", `echo $name;`, `echo strrev($name);`, "")},
		{"encoder of another language", Go, patchOf("", "fmt.Fprint(w, name)", "fmt.Fprint(w, htmlspecialchars(name))", "")},
		{"sql still built", PHP, patchOf("", `$r = $db->query("SELECT * FROM t WHERE id = " . $id);`,
			`$s = $db->prepare("SELECT * FROM t WHERE id = " . $id);`+"\n$s->execute();", "")},
		{"sql with no placeholder", PHP, patchOf("", `$r = $db->query("SELECT * FROM t WHERE id = " . $id);`,
			`$s = $db->prepare("SELECT * FROM t WHERE id = 1");`+"\n$s->execute();", "")},
		{"sql fix drops a check", PHP, patchOf("", "if (!is_admin()) { exit; }\n"+`$r = $db->query("SELECT * FROM t WHERE id = " . $id);`,
			`$s = $db->prepare("SELECT * FROM t WHERE id = ?");`+"\n$s->execute([$id]);", "")},
		{"sql fix adds a line of its own", PHP, patchOf("", `$r = $db->query("SELECT * FROM t WHERE id = " . $id);`,
			`$s = $db->prepare("SELECT * FROM t WHERE id = ?");`+"\n$s->execute([$id]);\n$_SESSION['admin'] = 1;", "")},
		{"nothing was built", PHP, patchOf("", `$r = $db->query("SELECT * FROM t");`,
			`$s = $db->prepare("SELECT * FROM t WHERE id = ?");`+"\n$s->execute([$id]);", "")},
		{"path check that removes a line", PHP, patchOf("", "check_auth();",
			"$p = realpath($f);\nif (strpos($p, '/srv/') !== 0) {\n    exit;\n}", "readfile($f);")},
		{"path check with no refusal", PHP, patchOf("", "",
			"$p = realpath($f);\nif (strpos($p, '/srv/') !== 0) {\n}", "readfile($f);")},
		{"path check before no open", PHP, patchOf("", "",
			"$p = realpath($f);\nif (strpos($p, '/srv/') !== 0) {\n    exit;\n}", "echo 'done';")},
		{"path check with an extra statement", PHP, patchOf("", "",
			"$p = realpath($f);\nif (strpos($p, '/srv/') !== 0) {\n    exit;\n}\n$admin = 1;", "readfile($f);")},
		{"empty", PHP, &Patch{}},
	} {
		if got, ok := Recognize(c.lang, c.p); ok {
			t.Errorf("%s: recognized as %s", c.name, got)
		}
	}
	if _, ok := Recognize(PHP, nil); ok {
		t.Error("nil patch recognized")
	}
	if !ValidTemplate("debug-off") || ValidTemplate("refactor") || len(Templates()) != 4 {
		t.Error("the set of templates is not the closed four")
	}
}
