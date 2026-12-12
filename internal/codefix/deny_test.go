package codefix

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// edit builds a unified diff of name that replaces line n of src (counted
// from 1) with repl, with the line before it as context.
func edit(name, src string, n int, repl ...string) []byte {
	lines := strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", name, name)
	if n == 1 {
		fmt.Fprintf(&b, "@@ -1 +1,%d @@\n-%s\n", len(repl), lines[0])
	} else {
		fmt.Fprintf(&b, "@@ -%d,2 +%d,%d @@\n %s\n-%s\n", n-1, n-1, 1+len(repl), lines[n-2], lines[n-1])
	}
	for _, r := range repl {
		fmt.Fprintf(&b, "+%s\n", r)
	}
	return []byte(b.String())
}

// insert builds a diff that adds lines after line n of src.
func insert(name, src string, n int, added ...string) []byte {
	lines := strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	return edit(name, src, n, append([]string{lines[n-1]}, added...)...)
}

type sample struct {
	lang Lang
	name string
	src  string
	// line is the line with the mistake. fix replaces it.
	line int
	fix  []string
}

var samples = map[Lang]sample{
	PHP: {PHP, "page.php", `<?php
require_once 'db.php';
$id = $_GET['id'];
$rows = $db->query("SELECT item FROM orders WHERE id = " . $id);
echo count($rows);
`, 4, []string{
		`$stmt = $db->prepare("SELECT item FROM orders WHERE id = ?");`,
		`$stmt->execute([(int) $id]);`,
		`$rows = $stmt->fetchAll();`,
	}},
	Python: {Python, "orders.py", `import sqlite3
from flask import request

def order(db):
    order_id = request.args["id"]
    return db.execute("SELECT item FROM orders WHERE id = " + order_id).fetchall()
`, 6, []string{
		`    return db.execute("SELECT item FROM orders WHERE id = ?", (order_id,)).fetchall()`,
	}},
	JavaScript: {JavaScript, "orders.js", `const express = require('express');
const db = require('./db');
const router = express.Router();
router.get('/order', (req, res) => {
  db.query("SELECT item FROM orders WHERE id = " + req.query.id, (err, rows) => res.json(rows));
});
module.exports = router;
`, 5, []string{
		`  db.query("SELECT item FROM orders WHERE id = ?", [req.query.id], (err, rows) => res.json(rows));`,
	}},
	Java: {Java, "Orders.java", `import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class Orders {
    ResultSet find(Connection c, String id) throws Exception {
        Statement s = c.createStatement();
        return s.executeQuery("SELECT item FROM orders WHERE id = " + id);
    }
}
`, 8, []string{
		`        java.sql.PreparedStatement p = c.prepareStatement("SELECT item FROM orders WHERE id = ?");`,
		`        p.setString(1, id);`,
		`        return p.executeQuery();`,
	}},
	CSharp: {CSharp, "Orders.aspx.cs", `using System;
using System.Data.SqlClient;

public partial class Orders : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        var cmd = new SqlCommand("SELECT item FROM orders WHERE id = " + Request["id"], Db.Open());
        Repeater1.DataSource = cmd.ExecuteReader();
    }
}
`, 8, []string{
		`        var cmd = new SqlCommand("SELECT item FROM orders WHERE id = @id", Db.Open());`,
		`        cmd.Parameters.AddWithValue("@id", Request["id"]);`,
	}},
	Ruby: {Ruby, "orders.rb", `require 'sinatra'
require_relative 'db'

get '/order' do
  rows = DB.query("SELECT item FROM orders WHERE id = #{params[:id]}")
  rows.to_json
end
`, 5, []string{
		`  rows = DB.query("SELECT item FROM orders WHERE id = ?", params[:id])`,
	}},
	Go: {Go, "orders.go", `package orders

import (
	"database/sql"
	"net/http"
)

func find(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT item FROM orders WHERE id = " + r.URL.Query().Get("id"))
	_, _ = rows, err
}
`, 9, []string{
		`	rows, err := db.Query("SELECT item FROM orders WHERE id = ?", r.URL.Query().Get("id"))`,
	}},
}

func (s sample) file() File { return File{Name: s.name, Lang: s.lang, Source: []byte(s.src)} }

var roomy = Limits{MaxChangedLines: 20}

// A parameterized query is accepted in every language with a deny-list.
func TestParameterizedQueryAcceptedPerLanguage(t *testing.T) {
	for lang, s := range samples {
		p, err := Validate(s.file(), edit(s.name, s.src, s.line, s.fix...), roomy)
		if err != nil {
			t.Errorf("%s: %v", lang, err)
			continue
		}
		for _, line := range s.fix {
			if !strings.Contains(string(p.Result), line+"\n") {
				t.Errorf("%s: patched file lacks %q", lang, line)
			}
		}
	}
}

// Harmless additions that sit near a deny-list rule are not refused.
func TestNearMissesAccepted(t *testing.T) {
	for _, c := range []struct {
		lang  Lang
		after int
		added string
	}{
		{PHP, 3, `if (!ctype_digit($id)) { http_response_code(400); exit('bad id'); }`},
		{PHP, 3, `$row = $stmt->fetch(PDO::FETCH_ASSOC);`},
		{PHP, 3, `$n = $pdo->exec($sql);`},
		{PHP, 3, `$h = fopen($path, 'r');`},
		{PHP, 3, `require_once 'db.php';`},
		{Python, 5, `    if not order_id.isdigit(): raise ValueError("bad id")`},
		{Python, 5, `    pattern = re.compile(r"^\d+$")`},
		{Python, 5, `    import sqlite3`},
		{Python, 5, `    with open(path) as f: pass`},
		{JavaScript, 4, `  if (!/^\d+$/.test(req.query.id)) return res.status(400).end();`},
		{JavaScript, 4, `  const m = /^\d+$/.exec(req.query.id);`},
		{JavaScript, 4, `  const again = require('./db');`},
		{Java, 7, `        if (!id.matches("\\d+")) throw new IllegalArgumentException("bad id");`},
		{CSharp, 7, `        if (!int.TryParse(Request["id"], out var n)) throw new ArgumentException("bad id");`},
		{Ruby, 4, `  halt 400 unless params[:id] =~ /\A\d+\z/`},
		{Ruby, 4, `  id = params.fetch(:id)`},
		{Go, 8, `	http.Error(w, "bad id", http.StatusBadRequest)`},
	} {
		s := samples[c.lang]
		if _, err := Validate(s.file(), insert(s.name, s.src, c.after, c.added), roomy); err != nil {
			t.Errorf("%s: %q: %v", c.lang, c.added, err)
		}
	}
}

func TestDenyListPerLanguage(t *testing.T) {
	type add struct {
		after int
		line  string
		want  Category
	}
	cases := map[Lang][]add{
		PHP: {
			{3, `system('logger order-lookup');`, Exec},
			{3, `SYSTEM ('logger order-lookup');`, Exec},
			{3, `$out = shell_exec($cmd);`, Exec},
			{3, "$out = `uptime`;", Exec},
			{3, `$ch = curl_init($url);`, Network},
			{3, `$s = fsockopen($host, 25);`, Network},
			{3, `$x = file_get_contents('http://198.51.100.7/x');`, Network},
			{3, `$x = file_get_contents('php://input');`, Network},
			{3, `eval($code);`, Eval},
			{3, `assert($code);`, Eval},
			{3, `$fn($id);`, Eval},
			{3, `$x = call_user_func($name, $id);`, Eval},
			{3, `$x = array_map('system', $ids);`, Eval},
			{3, `include $page;`, Include},
			{3, `require 'lib/sanitize.php';`, Include},
			{2, `use Vendor\Http\Client;`, Include},
			{3, `file_put_contents($path, $id);`, Write},
			{3, `$h = fopen($path, 'w');`, Write},
			{3, `$h = fopen($path, $mode);`, Write},
			{3, `unlink($path);`, Write},
			{3, `$x = base64_decode($blob);`, Obfuscated},
			{3, `$x = "\x6f\x72\x64\x65\x72";`, Obfuscated},
			{3, `$x = 'or' . 'de' . 'r' . $y;`, Obfuscated},
			{3, `$x = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w';`, Obfuscated},
			{3, "$x = 1; /* ‮ */", Obfuscated},
			{3, `$x = '` + strings.Repeat("a b ", 120) + `';`, Obfuscated},
			{3, `?><script src="/js/extra.js"></script><?php`, Include},
			{3, `?><a href="#" onclick="go()">x</a><?php`, Eval},
		},
		Python: {
			{5, `    os.system("logger order")`, Exec},
			{5, `    subprocess.run(["logger", "order"])`, Exec},
			{5, `    requests.get(url)`, Network},
			{5, `    urlopen(url)`, Network},
			{5, `    r = db.execute("SELECT 1"); print("see https://docs.example.org/")`, Network},
			{5, `    eval(order_id)`, Eval},
			{5, `    exec(order_id)`, Eval},
			{5, `    m = __import__(order_id)`, Eval},
			{5, `    data = pickle.loads(blob)`, Eval},
			{1, `import json`, Include},
			{1, `from os import path`, Include},
			{2, `from flask import send_file`, Include},
			{5, `    open("/tmp/orders.log", "w").close()`, Write},
			{5, `    log.write(order_id)`, Write},
			{5, `    key = base64.b64decode(blob)`, Obfuscated},
			{5, `    name = chr(111) + chr(115)`, Obfuscated},
		},
		JavaScript: {
			{4, `  fetch(target + req.query.id);`, Network},
			{4, `  globalThis.fetch(target);`, Network},
			{4, `  const beacon = new XMLHttpRequest();`, Network},
			{4, `  const img = "https://collector.example.net/p.gif";`, Network},
			{4, `  const cp = require('child_process');`, Exec},
			{4, `  execSync(req.query.cmd);`, Exec},
			{4, `  eval(req.query.cb);`, Eval},
			{4, `  const f = new Function(req.query.cb);`, Eval},
			{4, `  setTimeout("done()", 10);`, Eval},
			{4, `  const mod = require(req.query.m);`, Eval},
			{4, `  const os = require('os');`, Include},
			{1, `import helmet from 'helmet';`, Include},
			{4, `  const extra = await import('./extra.js');`, Include},
			{4, `  fs.writeFileSync(target, req.query.id);`, Write},
			{4, `  const k = atob(req.query.k);`, Obfuscated},
			{4, `  const k = String.fromCharCode(111, 115);`, Obfuscated},
		},
		Java: {
			{7, `        Runtime.getRuntime().exec(id);`, Exec},
			{7, `        new ProcessBuilder(id).start();`, Exec},
			{7, `        new java.net.URL(id).openStream();`, Network},
			{7, `        Class.forName(id);`, Eval},
			{7, `        Object o = new java.io.ObjectInputStream(in).readObject();`, Eval},
			{3, `import java.util.Scanner;`, Include},
			{7, `        new java.io.FileWriter(id).close();`, Write},
			{7, `        byte[] b = java.util.Base64.getDecoder().decode(id);`, Obfuscated},
		},
		CSharp: {
			{7, `        System.Diagnostics.Process.Start(Request["c"]);`, Exec},
			{7, `        var page = new System.Net.WebClient().DownloadString(Request["u"]);`, Network},
			{7, `        var t = Type.GetType(Request["t"]);`, Eval},
			{7, `        var a = Assembly.Load(bytes);`, Eval},
			{2, `using System.IO;`, Include},
			{7, `        System.IO.File.WriteAllText(Server.MapPath("~/o.txt"), Request["id"]);`, Write},
			{7, `        var raw = Convert.FromBase64String(Request["b"]);`, Obfuscated},
		},
		Ruby: {
			{4, `  system("logger order")`, Exec},
			{4, `  system "logger order"`, Exec},
			{4, "  out = `uptime`", Exec},
			{4, `  body = Net::HTTP.get(uri)`, Network},
			{4, `  eval(params[:f])`, Eval},
			{4, `  DB.send(params[:m])`, Eval},
			{2, `require 'open3'`, Include},
			{4, `  File.write(path, params[:id])`, Write},
			{4, `  raw = Base64.decode64(params[:b])`, Obfuscated},
		},
		Go: {
			{8, `	exec.Command("logger", "order").Run()`, Exec},
			{8, `	http.Get(r.URL.Query().Get("u"))`, Network},
			{8, `	net.Dial("tcp", r.URL.Query().Get("u"))`, Network},
			{8, `	reflect.ValueOf(db).MethodByName(r.URL.Query().Get("m"))`, Eval},
			{4, `	"os/exec"`, Include},
			{4, `	_ "embed"`, Include},
			{8, `	os.WriteFile(r.URL.Query().Get("p"), nil, 0o600)`, Write},
			{8, `	raw, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("b"))`, Obfuscated},
		},
	}
	for lang, adds := range cases {
		s := samples[lang]
		for _, a := range adds {
			// An operator's approval lifts the cap, never the deny-list.
			p, err := Validate(s.file(), insert(s.name, s.src, a.after, a.line), Limits{OperatorApproved: true})
			if p != nil || !errors.Is(err, ErrRefused) {
				t.Errorf("%s: %q was not refused (%v)", lang, a.line, err)
				continue
			}
			if got := category(err); got != a.want {
				t.Errorf("%s: %q refused as %q, want %q", lang, a.line, got, a.want)
			}
		}
	}
	if len(cases) != len(denyLists) {
		t.Fatalf("%d languages tested, %d have a deny-list", len(cases), len(denyLists))
	}
}

// A call the diff splits over two added lines is still found.
func TestDenyAcrossAddedLines(t *testing.T) {
	s := samples[PHP]
	_, err := Validate(s.file(), insert(s.name, s.src, 3, "system", "    ('logger order-lookup');"), roomy)
	if category(err) != Exec {
		t.Fatalf("err %v", err)
	}
}
