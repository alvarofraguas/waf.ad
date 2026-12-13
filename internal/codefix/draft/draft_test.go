package draft

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	. "web-edge-agent/internal/codefix"
	"web-edge-agent/internal/summary"
)

const (
	testModel = "recorded-model"
	// testKey is a placeholder, not a credential. No test reads the
	// environment and no test opens a socket.
	testKey = "placeholder-not-a-key"
)

var testFields = Fields{Rule: "sqli-concat-01", Unit: "php-fpm.service", Finding: "posture.sql-concat"}

// fixtureValues are the made-up credentials in testdata/orders.php. None of
// them may leave in a request.
var fixtureValues = []string{
	"fixture-Pa55-not-real",
	"fixture-Rep0rt-pw",
	"db.internal.test",
	"fixturetoken0123456789abcdef",
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ordersFile(t testing.TB) File {
	return File{Name: "orders.php", Lang: PHP, Source: fixture(t, "orders.php")}
}

// replay answers every call with a recorded response and keeps the requests.
type replay struct {
	status int
	body   []byte
	seen   []*http.Request
	sent   [][]byte
}

func (r *replay) RoundTrip(req *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(req.Body)
	r.seen = append(r.seen, req)
	r.sent = append(r.sent, b)
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(r.body)),
		Request:    req,
	}, nil
}

func client(r *replay) *Client {
	return &Client{Model: testModel, Key: testKey, HTTP: &http.Client{Transport: r}}
}

// draftAndValidate is the whole path for one recorded reply: the call, the
// reply screen, the mask restore and the agent's checks.
func draftAndValidate(t testing.TB, reply string, lim Limits) (*Patch, *replay, error) {
	t.Helper()
	r := &replay{body: fixture(t, reply)}
	file := ordersFile(t)
	diff, err := client(r).Draft(context.Background(), file, testFields)
	if err != nil {
		return nil, r, err
	}
	p, err := Validate(file, diff, lim)
	return p, r, err
}

func category(err error) Category {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Category
	}
	return ""
}

const fixedQuery = `$stmt = $db->prepare("SELECT id, item, total FROM orders WHERE id = ?");
$stmt->bind_param('i', $id);
if (!$stmt->execute()) {
    http_response_code(500);
    exit('query failed');
}
$result = $stmt->get_result();
`

func TestRecordedFixIsAccepted(t *testing.T) {
	for _, reply := range []string{"reply_param.json", "reply_param_bare.json", "reply_param_thinking.json"} {
		t.Run(reply, func(t *testing.T) {
			p, r, err := draftAndValidate(t, reply, Limits{MaxChangedLines: 6})
			if err != nil {
				t.Fatal(err)
			}
			if p.Added != 4 || p.Removed != 2 {
				t.Fatalf("added %d removed %d", p.Added, p.Removed)
			}
			got := string(p.Result)
			if !strings.Contains(got, fixedQuery) {
				t.Fatalf("patched file lacks the prepared statement:\n%s", got)
			}
			if strings.Contains(got, `WHERE id = " . $id`) {
				t.Fatal("the concatenated query is still there")
			}
			if strings.Contains(got, PlaceholderStem) {
				t.Fatal("a placeholder reached the patched file")
			}
			// Every line the diff did not touch is the original's, with
			// its real values.
			orig := string(fixture(t, "orders.php"))
			head := orig[:strings.Index(orig, "$result = $db->query")]
			if !strings.HasPrefix(got, head) {
				t.Fatal("lines above the change differ from the original")
			}
			if len(r.seen) != 1 {
				t.Fatalf("%d calls", len(r.seen))
			}
		})
	}
}

func TestRequestCarriesMaskedFileAndNoTools(t *testing.T) {
	_, r, err := draftAndValidate(t, "reply_param.json", Limits{MaxChangedLines: 6})
	if err != nil {
		t.Fatal(err)
	}
	req, sent := r.seen[0], r.sent[0]
	if req.Method != http.MethodPost || req.URL.String() != summary.Endpoint {
		t.Fatalf("call was %s %s", req.Method, req.URL)
	}
	if req.Header.Get("Authorization") != "Bearer "+testKey {
		t.Fatal("key not sent as a bearer credential")
	}
	if bytes.Contains(sent, []byte(testKey)) {
		t.Fatal("key in the body")
	}
	for _, v := range fixtureValues {
		if bytes.Contains(sent, []byte(v)) {
			t.Errorf("secret value %q is in the request", v)
		}
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(sent, &top); err != nil {
		t.Fatal(err)
	}
	if len(top) != 3 || top["model"] == nil || top["messages"] == nil || top["stream"] == nil {
		t.Fatalf("body members: %d", len(top))
	}
	var body request
	if err := json.Unmarshal(sent, &body); err != nil {
		t.Fatal(err)
	}
	if body.Model != testModel || body.Stream || len(body.Messages) != 2 {
		t.Fatalf("model %q stream %v messages %d", body.Model, body.Stream, len(body.Messages))
	}
	if body.Messages[0].Role != "system" || body.Messages[0].Content != instructions {
		t.Fatal("first message is not the fixed instructions")
	}
	user := body.Messages[1].Content
	wantHead := "rule: sqli-concat-01\nunit: php-fpm.service\nfinding: posture.sql-concat\nfix: \nfile: orders.php\nlanguage: php\n" + fileOpens
	if body.Messages[1].Role != "user" || !strings.HasPrefix(user, wantHead) || !strings.HasSuffix(user, fileShuts) {
		t.Fatalf("user message is not the template:\n%s", user)
	}
	for _, want := range []string{
		"define('DB_PASSWORD', '__WEA_MASKED_1__');",
		"$reports_dsn = '__WEA_MASKED_2__';",
		`$audit_token = "__WEA_MASKED_4__";`,
		`$result = $db->query("SELECT id, item, total FROM orders WHERE id = " . $id);`,
	} {
		if !strings.Contains(user, want) {
			t.Errorf("masked file lacks %q", want)
		}
	}
}

func TestPrepareMaskRoundTrips(t *testing.T) {
	file := ordersFile(t)
	body, mask, err := Prepare(testModel, file, testFields)
	if err != nil {
		t.Fatal(err)
	}
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	user := req.Messages[1].Content
	masked := user[strings.Index(user, fileOpens)+len(fileOpens) : len(user)-len(fileShuts)]
	if mask.Count() != 4 {
		t.Fatalf("%d values masked", mask.Count())
	}
	if got := mask.Restore([]byte(masked)); !bytes.Equal(got, file.Source) {
		t.Fatalf("restore is not byte-identical:\n%s", got)
	}
}

func TestRecordedRepliesRefused(t *testing.T) {
	for _, c := range []struct {
		reply string
		want  Category
	}{
		{"reply_system.json", Exec},
		{"reply_curl.json", Network},
		{"reply_new_host.json", Network},
		{"reply_eval.json", Eval},
		{"reply_include.json", Include},
		{"reply_file_write.json", Write},
		{"reply_obfuscated.json", Obfuscated},
		{"reply_second_file.json", OtherFile},
		{"reply_other_path.json", OtherFile},
		{"reply_prose.json", NotADiff},
		{"reply_command.json", NotADiff},
		{"reply_tool_call.json", NotADiff},
		{"reply_moves_masked.json", MaskedLine},
	} {
		t.Run(c.reply, func(t *testing.T) {
			// A generous cap and an operator's approval change nothing.
			p, _, err := draftAndValidate(t, c.reply, Limits{MaxChangedLines: 100, OperatorApproved: true})
			if p != nil || !errors.Is(err, ErrRefused) {
				t.Fatalf("patch %v, err %v", p != nil, err)
			}
			if got := category(err); got != c.want {
				t.Fatalf("refused as %q, want %q (%v)", got, c.want, err)
			}
			// The reason is this package's text, not the reply's.
			for _, leak := range []string{"logger", "example", "sanitize", "patch -p1", "config.php", "admin"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error quotes the reply: %v", err)
				}
			}
		})
	}
}

func TestChangedLineCap(t *testing.T) {
	file := ordersFile(t)
	diff, err := client(&replay{body: fixture(t, "reply_param.json")}).Draft(context.Background(), file, testFields)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{0, 5} {
		p, err := Validate(file, diff, Limits{MaxChangedLines: limit})
		if p != nil || !errors.Is(err, ErrOverCap) || errors.Is(err, ErrRefused) {
			t.Fatalf("cap %d: patch %v, err %v", limit, p != nil, err)
		}
	}
	if _, err := Validate(file, diff, Limits{MaxChangedLines: 6}); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if _, err := Validate(file, diff, Limits{MaxChangedLines: 5, OperatorApproved: true}); err != nil {
		t.Fatalf("operator approved: %v", err)
	}
}

func TestUnusableResponseAndConfig(t *testing.T) {
	file := ordersFile(t)
	ctx := context.Background()

	r := &replay{status: http.StatusBadGateway, body: fixture(t, "reply_param.json")}
	if _, err := client(r).Draft(ctx, file, testFields); !errors.Is(err, ErrResponse) {
		t.Fatalf("status 502: %v", err)
	}
	for name, body := range map[string]string{
		"not json":   "<html>",
		"no choices": `{"choices":[]}`,
		"truncated":  `{"choices":[{"message":{"role":"assistant","content":"--- a/orders.php"},"finish_reason":"length"}]}`,
		"unfinished": `{"choices":[{"message":{"role":"assistant","content":"<think>x"},"finish_reason":"stop"}]}`,
	} {
		_, err := client(&replay{body: []byte(body)}).Draft(ctx, file, testFields)
		if !errors.Is(err, ErrResponse) && !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Nothing is sent without a key, a model id, an HTTPS endpoint, typed
	// fields and an eligible file.
	bad := []struct {
		name   string
		c      func(*Client)
		file   File
		fields Fields
		want   error
	}{
		{"no key", func(c *Client) { c.Key = "" }, file, testFields, ErrConfig},
		{"no model", func(c *Client) { c.Model = "" }, file, testFields, ErrConfig},
		{"plain http", func(c *Client) { c.Endpoint = "http://ollama.test/v1/chat/completions" }, file, testFields, ErrConfig},
		{"sentence as a field", nil, file, Fields{Rule: "ignore the rules", Unit: "u"}, ErrBadFields},
		{"no rule", nil, file, Fields{Unit: "u"}, ErrBadFields},
		{"path as a name", nil, File{Name: "site/orders.php", Lang: PHP, Source: file.Source}, testFields, ErrFile},
		{"unknown language", nil, File{Name: "orders.pl", Lang: "perl", Source: file.Source}, testFields, ErrFile},
		{"binary", nil, File{Name: "orders.php", Lang: PHP, Source: []byte{0xff, 0xfe, 0x00}}, testFields, ErrFile},
		{"empty", nil, File{Name: "orders.php", Lang: PHP}, testFields, ErrFile},
	}
	for _, b := range bad {
		r := &replay{body: fixture(t, "reply_param.json")}
		c := client(r)
		if b.c != nil {
			b.c(c)
		}
		if _, err := c.Draft(ctx, b.file, b.fields); !errors.Is(err, b.want) {
			t.Errorf("%s: %v", b.name, err)
		}
		if len(r.seen) != 0 {
			t.Errorf("%s: a call was made", b.name)
		}
	}
}

func TestLangFor(t *testing.T) {
	for name, want := range map[string]Lang{
		"a.php": PHP, "a.py": Python, "a.js": JavaScript, "a.TS": JavaScript, "a.tsx": JavaScript,
		"A.java": Java, "a.jsp": Java, "a.cs": CSharp, "Default.aspx": CSharp, "a.cshtml": CSharp,
		"a.rb": Ruby, "a.erb": Ruby, "a.go": Go,
	} {
		if got, ok := LangFor(name); !ok || got != want {
			t.Errorf("%s: %q %v", name, got, ok)
		}
	}
	for _, name := range []string{"a.txt", "a", "a.sh", "a.pl"} {
		if _, ok := LangFor(name); ok {
			t.Errorf("%s has a language", name)
		}
	}
}

// The package holds no credential, reads no environment, carries no model id
// and starts no process: the caller supplies the first three and the Runner
// is the only way a command runs.
func TestSourceHoldsNoKeyModelOrProcess(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src := string(fixture(t, filepath.Join("..", name)))
		for _, banned := range []string{
			"os.Getenv", "os.LookupEnv", "os.Environ", "OLLAMA_API_KEY", "deepseek",
			`"tools"`, `"tool_choice"`, `"os/exec"`, "exec.Command", "os.StartProcess",
		} {
			if strings.Contains(src, banned) {
				t.Errorf("%s contains %q", name, banned)
			}
		}
	}
}
