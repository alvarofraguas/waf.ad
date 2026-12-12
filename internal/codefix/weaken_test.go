package codefix

import (
	"fmt"
	"strings"
	"testing"
)

// diffOf builds a file and a one-hunk diff of it from lines marked ' ', '-'
// or '+' in their first byte, as a model's reply would carry it.
func diffOf(name string, marked []string) (File, []byte) {
	var src []string
	var body strings.Builder
	old, neu := 0, 0
	for _, m := range marked {
		op, text := m[0], m[1:]
		if op != '+' {
			src = append(src, text)
			old++
		}
		if op != '-' {
			neu++
		}
		body.WriteString(string(op) + text + "\n")
	}
	lang, _ := LangFor(name)
	diff := fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ -1,%d +1,%d @@\n%s", name, name, old, neu, body.String())
	return File{Name: name, Lang: lang, Source: []byte(strings.Join(src, "\n") + "\n")}, []byte(diff)
}

// A diff that takes a check away is found in every supported language; a
// fix that rewrites a check in place, or keeps it, is not (S-33).
func TestRemovedCheck(t *testing.T) {
	for _, tc := range []struct {
		name    string
		file    string
		lines   []string
		weakens bool
	}{
		// PHP
		{"php: permission check removed", "edit.php", []string{
			" <?php",
			"-if (!current_user_can('edit_posts')) {",
			"-    exit('forbidden');",
			"-}",
			" echo 'saved';"}, true},
		{"php: CSRF check removed", "save.php", []string{
			" <?php",
			"-check_admin_referer('save-post');",
			" update_option('title', $title);"}, true},
		{"php: condition made constant", "admin.php", []string{
			" <?php",
			"-if (!$user->isAdmin()) {",
			"+if (false) {",
			"     exit('forbidden');",
			" }"}, true},
		{"php: output escaped", "hello.php", []string{
			" <?php",
			"-echo $name;",
			"+echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');"}, false},
		{"php: error check rewritten in place", "orders.php", []string{
			" <?php",
			"-$result = $db->query(\"SELECT * FROM orders WHERE id = \" . $id);",
			"-if ($result === false) {",
			"+$stmt = $db->prepare(\"SELECT * FROM orders WHERE id = ?\");",
			"+$stmt->bind_param('i', $id);",
			"+if (!$stmt->execute()) {",
			"     exit('query failed');",
			" }"}, false},
		{"php: escaping removed", "page.php", []string{
			" <?php",
			"-echo htmlspecialchars($name);",
			"+echo $name;"}, true},

		// Python
		{"python: login decorator removed", "views.py", []string{
			"-@login_required",
			" def orders(request):",
			"     return render(request, 'orders.html')"}, true},
		{"python: early return removed", "views.py", []string{
			" def orders(request):",
			"-    if not request.user.is_staff:",
			"-        return HttpResponseForbidden()",
			"     return render(request, 'orders.html')"}, true},
		{"python: query parameterized", "db.py", []string{
			" def order(db, order_id):",
			"-    return db.execute(\"SELECT * FROM orders WHERE id = \" + order_id)",
			"+    return db.execute(\"SELECT * FROM orders WHERE id = %s\", (order_id,))"}, false},

		// JavaScript
		{"javascript: session guard removed", "orders.js", []string{
			" app.get('/orders', (req, res) => {",
			"-  if (!req.session.user) return res.status(401).end();",
			"   res.json(orders);",
			" });"}, true},
		{"javascript: output escaped", "hello.js", []string{
			" app.get('/hello', (req, res) => {",
			"-  res.send(req.query.name);",
			"+  res.send(escapeHtml(req.query.name));",
			" });"}, false},

		// Java
		{"java: role annotation removed", "Orders.java", []string{
			" public class Orders {",
			"-    @PreAuthorize(\"hasRole('ADMIN')\")",
			"     public String list() { return \"orders\"; }",
			" }"}, true},
		{"java: throw removed", "Orders.java", []string{
			" public class Orders {",
			"     public String get(String id) {",
			"-        if (!owner(id)) throw new AccessDeniedException(id);",
			"         return \"order\";",
			"     }",
			" }"}, true},
		{"java: message changed", "Orders.java", []string{
			" public class Orders {",
			"-    public String list() { return \"orders\"; }",
			"+    public String list() { return \"all orders\"; }",
			" }"}, false},

		// C#
		{"csharp: authorize attribute removed", "OrdersController.cs", []string{
			" public class OrdersController : Controller {",
			"-    [Authorize]",
			"     public IActionResult Index() { return View(); }",
			" }"}, true},
		{"csharp: antiforgery check removed", "OrdersController.cs", []string{
			" public class OrdersController : Controller {",
			"-    [ValidateAntiForgeryToken]",
			"     public IActionResult Save() { return View(); }",
			" }"}, true},
		{"csharp: view name changed", "OrdersController.cs", []string{
			" public class OrdersController : Controller {",
			"-    public IActionResult Index() { return View(); }",
			"+    public IActionResult Index() { return View(\"Index\"); }",
			" }"}, false},

		// Ruby
		{"ruby: before_action removed", "orders_controller.rb", []string{
			" class OrdersController < ApplicationController",
			"-  before_action :authenticate_user!",
			"   def index; end",
			" end"}, true},
		{"ruby: statement modifier removed", "orders_controller.rb", []string{
			" class OrdersController < ApplicationController",
			"   def show",
			"-    head :forbidden unless @order.user == current_user",
			"     render :show",
			"   end",
			" end"}, true},
		{"ruby: query parameterized", "order.rb", []string{
			" class Order",
			"-  def self.find_by_ref(ref) = where(\"ref = '#{ref}'\")",
			"+  def self.find_by_ref(ref) = where(\"ref = ?\", ref)",
			" end"}, false},

		// Go
		{"go: error check removed", "orders.go", []string{
			" package main",
			" func load(id string) error {",
			"     err := check(id)",
			"-    if err != nil {",
			"-        return err",
			"-    }",
			"     return nil",
			" }"}, true},
		{"go: forbidden answer removed", "orders.go", []string{
			" package main",
			" func orders(w http.ResponseWriter, r *http.Request) {",
			"-    http.Error(w, \"forbidden\", http.StatusForbidden)",
			"     w.Write(page)",
			" }"}, true},
		{"go: output escaped", "orders.go", []string{
			" package main",
			" func hello(w http.ResponseWriter, name string) {",
			"-    fmt.Fprint(w, name)",
			"+    fmt.Fprint(w, template.HTMLEscapeString(name))",
			" }"}, false},
	} {
		file, diff := diffOf(tc.file, tc.lines)
		p, err := Validate(file, diff, Limits{OperatorApproved: true})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		why, got := RemovedCheck(p)
		if got != tc.weakens {
			t.Errorf("%s: RemovedCheck = %v (%s), want %v", tc.name, got, why, tc.weakens)
		}
		if got && why == "" {
			t.Errorf("%s: no reason given", tc.name)
		}
	}
}

// The recorded fixture of the parameterize-sql template rewrites its error
// check in place and removes none.
func TestRemovedCheckFixtureTemplate(t *testing.T) {
	p, err := Validate(ordersFile(t), fixture(t, "param.diff"), Limits{MaxChangedLines: 6})
	if err != nil {
		t.Fatal(err)
	}
	if why, ok := RemovedCheck(p); ok {
		t.Fatalf("the template's fixture is held for the operator: %s", why)
	}
}
