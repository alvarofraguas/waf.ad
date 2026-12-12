package syntax

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"web-edge-agent/internal/attach"
	. "web-edge-agent/internal/codefix"
)

// recorder is a Runner that keeps the commands instead of running them.
type recorder struct {
	ran  []attach.Command
	fail error
}

func (r *recorder) Run(_ context.Context, c attach.Command) error {
	r.ran = append(r.ran, c)
	return r.fail
}

func TestSyntaxChecksAreRecordedArgumentLists(t *testing.T) {
	abs := func(name string) string { return filepath.Join(t.TempDir(), name) }
	project := abs("Shop.csproj")
	for _, c := range []struct {
		lang    Lang
		file    string
		project string
		want    []string
	}{
		{PHP, "orders.php", "", []string{"php", "-l"}},
		{Python, "orders.py", "", []string{"python3", "-m", "py_compile"}},
		{JavaScript, "orders.js", "", []string{"node", "--check"}},
		{JavaScript, "orders.mjs", "", []string{"node", "--check"}},
		{Ruby, "orders.rb", "", []string{"ruby", "-c"}},
		{Go, "orders.go", "", []string{"gofmt", "-e", "-l"}},
	} {
		r := &recorder{}
		path := abs(c.file)
		if err := Check(context.Background(), r, c.lang, path, c.project); err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		if len(r.ran) != 1 || !reflect.DeepEqual(r.ran[0].Argv, append(c.want, path)) || r.ran[0].Stdin != "" || r.ran[0].MayFail {
			t.Errorf("%s: ran %v", c.file, r.ran)
		}
	}

	// C# builds the project the pack names, and only then.
	r := &recorder{}
	cs := abs("Orders.aspx.cs")
	if err := Check(context.Background(), r, CSharp, cs, project); err != nil {
		t.Fatal(err)
	}
	if want := []string{"dotnet", "build", "--nologo", "--no-restore", project}; !reflect.DeepEqual(r.ran[0].Argv, want) {
		t.Fatalf("ran %v", r.ran[0].Argv)
	}

	none := &recorder{}
	for _, c := range []struct {
		lang          Lang
		file, project string
		want          error
	}{
		{CSharp, cs, "", ErrNoSyntaxCheck},
		{CSharp, cs, "Shop.csproj", ErrFile},
		{JavaScript, abs("orders.ts"), "", ErrNoSyntaxCheck},
		{Java, abs("Orders.java"), "", ErrNoSyntaxCheck},
		{Ruby, abs("orders.erb"), "", ErrNoSyntaxCheck},
		{PHP, "orders.php", "", ErrFile},
		{PHP, "-r", "", ErrFile},
	} {
		if err := Check(context.Background(), none, c.lang, c.file, c.project); !errors.Is(err, c.want) {
			t.Errorf("%s %s: %v", c.lang, c.file, err)
		}
	}
	if len(none.ran) != 0 {
		t.Fatalf("ran %v", none.ran)
	}

	// A failing check is the Runner's error, unchanged.
	failed := errors.New("exit status 255")
	if err := Check(context.Background(), &recorder{fail: failed}, PHP, abs("orders.php"), ""); !errors.Is(err, failed) {
		t.Fatalf("err %v", err)
	}
}
