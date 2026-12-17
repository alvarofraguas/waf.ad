package codefix

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFixFor(t *testing.T) {
	for rule, want := range map[string]Template{
		"sqli.union-select-query": TemplateSQL,
		"xss.script-tag":          TemplateEscape,
		"traversal.dot-dot":       TemplatePath,
		"rfi.remote-include":      TemplatePath,
		"cmdi.amp-whoami-body":    TemplateCommand,
		// A pattern of an automated rules update names its family
		// after the prefix.
		"auto.sqli-fixture-query": TemplateSQL,
		"auto.cmdi.fixture-body":  TemplateCommand,
		"ssti.probe-dollar-query": TemplateExpression,
	} {
		if got, ok := FixFor(rule); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", rule, got, ok, want)
		}
	}
	for _, rule := range []string{"scanner.tool-name", "deser.probe", "secretfile.dotenv", "webshell.marker", "unit.new-listener", "sqli", ""} {
		if got, ok := FixFor(rule); ok && rule != "sqli" {
			t.Errorf("%s: a fix of kind %q answers it", rule, got)
		}
	}
}

func TestForbiddenFile(t *testing.T) {
	for _, rel := range []string{
		"vendor/lib/db.php", "app/node_modules/x/index.js", "wp-includes/query.php", "wp-admin/edit.php",
		"lib/site-packages/orm/base.py", ".git/hooks/post-merge.py", "static/app.min.js",
		"wp-config.php", "config.php", "app/settings.py", "inc/database.php", `inc\Config.PHP`,
	} {
		if _, no := ForbiddenFile(rel, TemplateSQL); !no {
			t.Errorf("%s: a fix may change it", rel)
		}
	}
	for _, rel := range []string{"orders.php", "shop/cart/view.php", "app/views.py", "reconfigure.php", "vendors.php", "admin/users.jsp"} {
		if why, no := ForbiddenFile(rel, TemplateSQL); no {
			t.Errorf("%s: forbidden as %s", rel, why)
		}
	}
	// A settings file is open to the fix that turns a debug flag off, and
	// to no other; third-party code is closed to it too.
	if _, no := ForbiddenFile("app/settings.py", TemplateDebug); no {
		t.Error("debug-off may not change a settings file")
	}
	if _, no := ForbiddenFile("vendor/app/settings.py", TemplateDebug); !no {
		t.Error("debug-off may change third-party code")
	}
}

func TestProtected(t *testing.T) {
	for _, line := range []string{
		`if (!password_verify($pass, $row['hash'])) {`,
		`session_start();`,
		`    if not check_password_hash(user.pw, form.pw):`,
		`if (!hmac.compare_digest(a, b)) {`,
		`const ok = crypto.timingSafeEqual(a, b);`,
		`if (!current_user_can('edit_posts')) {`,
		`MessageDigest md = MessageDigest.getInstance("SHA-256");`,
		`before_action :authenticate_user!`,
	} {
		for _, p := range []*Patch{{AddedLines: []string{line}}, {RemovedLines: []string{line}}} {
			if _, no := Protected(p); !no {
				t.Errorf("a fix may change: %s", line)
			}
		}
	}
	for _, line := range []string{
		`$stmt = $db->prepare("SELECT id FROM users WHERE password = ?");`,
		`$stmt->bind_param('s', $session);`,
		`echo htmlspecialchars($row['login']);`,
		`// password_verify( is called by the caller`,
		`$authorized_by = $row['authorize'];`,
	} {
		if why, no := Protected(&Patch{AddedLines: []string{line}}); no {
			t.Errorf("%s: %s", line, why)
		}
	}
}

func TestWeak(t *testing.T) {
	for _, c := range []struct {
		name string
		lang Lang
		kind Template
		src  string
		want int
	}{
		{"php statement joined to a value", PHP, TemplateSQL, "<?php\n$r = $db->query(\"SELECT a FROM t WHERE id = \" . $id);\n", 1},
		{"php prepared statement", PHP, TemplateSQL, "<?php\n$s = $db->prepare(\"SELECT a FROM t WHERE id = ?\");\n$s->bind_param('i', $id);\n", 0},
		{"php fixed statement", PHP, TemplateSQL, "<?php\n$r = $db->query(\"SELECT a FROM t WHERE live = 1\");\n", 0},
		{"python formatted statement", Python, TemplateSQL, "cur.execute(\"SELECT a FROM t WHERE id = %s\" % ident)\n", 1},
		{"python bound statement", Python, TemplateSQL, "cur.execute(\"SELECT a FROM t WHERE id = %s\", (ident,))\n", 0},
		{"a comment is not code", PHP, TemplateSQL, "<?php\n// $db->query(\"SELECT a FROM t WHERE id = \" . $id);\n", 0},
		{"php value written out", PHP, TemplateEscape, "<?php\necho $_GET['name'];\necho htmlspecialchars($row['item']);\necho 'fixed text';\n", 1},
		{"aspx value written out", CSharp, TemplateEscape, "<div><%= Request[\"q\"] %></div>\n<div><%: Request[\"q\"] %></div>\n", 1},
		{"php open by a value", PHP, TemplatePath, "<?php\n$f = fopen($dir . $_GET['f'], 'r');\n", 1},
		{"python open by a joined value", Python, TemplatePath, "target = os.path.join(base, name)\nwith open(target, 'rb') as handle:\n    pass\n", 1},
		{"php open by fixed text", PHP, TemplatePath, "<?php\n$f = fopen('/var/data/list.txt', 'r');\ninclude 'header.php';\n", 0},
		{"php open after a check", PHP, TemplatePath, "<?php\n$p = realpath($dir . '/' . $name);\nif (strpos($p, $dir) !== 0) { exit; }\n$f = fopen($p, 'r');\n", 0},
		{"php command joined to a value", PHP, TemplateCommand, "<?php\n$out = shell_exec(\"ping -c 1 \" . $host);\n", 1},
		{"php command with a value inside", PHP, TemplateCommand, "<?php\nsystem(\"ping -c 1 $host\");\n", 1},
		{"php fixed command", PHP, TemplateCommand, "<?php\n$out = shell_exec(\"uptime\");\nsystem('df -h');\n", 0},
		{"php quoted value", PHP, TemplateCommand, "<?php\n$out = shell_exec(\"ping -c 1 \" . escapeshellarg($host));\n", 0},
		{"php command after a test", PHP, TemplateCommand, "<?php\nif (!preg_match('/^[A-Za-z0-9.:-]+$/', $host)) {\n    http_response_code(400);\n    exit;\n}\n$out = shell_exec(\"ping -c 1 \" . $host);\n", 0},
		{"php command after a loose test", PHP, TemplateCommand, "<?php\nif (!preg_match('/^.+$/', $host)) { exit; }\n$out = shell_exec(\"ping -c 1 \" . $host);\n", 1},
		{"php statement run by a method", PHP, TemplateCommand, "<?php\n$n = $pdo->exec(\"DELETE FROM t WHERE id = \" . $id);\n", 0},
		{"aspx process arguments", CSharp, TemplateCommand, "var psi = new System.Diagnostics.ProcessStartInfo(\"cmd.exe\", \"/c ping -n 1 \" + host);\nvar p = System.Diagnostics.Process.Start(psi);\n", 1},
		{"python shell command", Python, TemplateCommand, "out = subprocess.check_output(\"ping -c 1 \" + host, shell=True)\nos.system('uptime')\n", 1},
		{"python shell by a name", Python, TemplateCommand, "subprocess.run(cmd, shell=True)\n", 1},
		{"go shell line", Go, TemplateCommand, "out, err := exec.Command(\"sh\", \"-c\", \"ping -c 1 \"+host).Output()\n", 1},
		{"java runtime exec", Java, TemplateCommand, "Process p = Runtime.getRuntime().exec(\"ping -c 1 \" + host);\n", 1},
		{"jsp expression from a value", Java, TemplateExpression, "<%\n    String expr = request.getParameter(\"expr\");\n    ELProcessor elp = new ELProcessor();\n    value = elp.eval(expr);\n%>\n", 1},
		{"jsp fixed expression", Java, TemplateExpression, "<%\n    value = elp.eval(\"1 + 1\");\n%>\n", 0},
		{"jsp expression after a test", Java, TemplateExpression, "<%\n    if (!expr.matches(\"^[A-Za-z0-9_.:-]*$\")) { response.sendError(400); return; }\n    value = elp.eval(expr);\n%>\n", 0},
		{"php eval of a value", PHP, TemplateExpression, "<?php\n$r = eval('return ' . $_GET['e'] . ';');\n", 1},
		{"python template from a value", Python, TemplateExpression, "return render_template_string(request.args.get('t'))\n", 1},
		{"a method named evaluate is another call", Java, TemplateExpression, "double v = model.evaluate(input);\n", 0},
		{"debug flag on", Python, TemplateDebug, "DEBUG = True\nALLOWED = ['x']\n", 1},
		{"debug flag off", Python, TemplateDebug, "DEBUG = False\n", 0},
	} {
		if got := Weak(c.lang, c.kind, []byte(c.src)); len(got) != c.want {
			t.Errorf("%s: lines %v, want %d", c.name, got, c.want)
		}
	}
}

// The fixture page holds a statement built from a value; the fixture fix
// binds it, and the file it leaves holds none.
func TestStillWeak(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("testdata", "orders.php"))
	if err != nil {
		t.Fatal(err)
	}
	diff, err := os.ReadFile(filepath.Join("testdata", "param.diff"))
	if err != nil {
		t.Fatal(err)
	}
	if at := Weak(PHP, TemplateSQL, src); len(at) != 1 {
		t.Fatalf("lines of the fixture: %v", at)
	}
	if kind, _, ok := AnyWeak(PHP, src); !ok || kind != TemplateSQL {
		t.Fatalf("kind found in the fixture: %q", kind)
	}
	p, err := Validate(File{Name: "orders.php", Lang: PHP, Source: src}, diff, Limits{OperatorApproved: true})
	if err != nil {
		t.Fatal(err)
	}
	if StillWeak(PHP, TemplateSQL, src, p) {
		t.Error("the fixture fix leaves the statement built from a value")
	}
	if !StillWeak(PHP, TemplateSQL, src, &Patch{Result: src}) || !StillWeak(PHP, TemplateSQL, src, nil) {
		t.Error("a patch that changes nothing passes")
	}
}
