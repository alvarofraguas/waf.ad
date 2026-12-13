// Package codefix is the library behind SPEC.md section 11.1: a code mistake
// that a case points at may be fixed by a model-drafted patch to one file.
//
// The steps, in the order a caller uses them:
//
//	Prepare   masks secret values in the one file and builds the request
//	          body: a fixed template, the typed case fields, no tools.
//	Client    sends it and screens the reply as data. Only a unified diff
//	          of that one file is kept; prose, commands, a tool call, or a
//	          diff to any other path is refused. Prepare and Client are in
//	          package draft, which only the notifier links.
//	Validate  is the agent's own check of the diff against the original:
//	          one file, the pack's changed-line cap, and a static deny-list
//	          per language for added network calls, process execution,
//	          eval, new includes, new file writes and obfuscated literals.
//	Syntax    is the language's own syntax check as a separate argument
//	          list, run through a Runner (package syntax, agent only).
//	Recognize says whether a validated patch is one of the closed set of
//	          typed fix templates, by its structure (templates.go).
//	Apply     writes the fix atomically, keeps the original outside the
//	          site, and keeps the file's mode and owner.
//	Rollback  restores the original byte-identical.
//
// The model drafts. It decides nothing: every check here is made by the
// agent on the bytes, and a reply that fails one is dropped without being
// quoted. The health probe, the replay of benign requests and the error-rate
// watch of section 11.1 belong to the agent and are not in this package.
//
// The package holds no credential and no model id, reads no environment,
// starts no process and links no HTTP client: the root agent links it.
package codefix

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Lang is a language with a deny-list.
type Lang string

const (
	PHP        Lang = "php"
	Python     Lang = "python"
	JavaScript Lang = "javascript" // and TypeScript
	Java       Lang = "java"       // and JSP
	CSharp     Lang = "csharp"     // and ASP.NET pages
	Ruby       Lang = "ruby"
	Go         Lang = "go"
)

var extensions = map[string]Lang{
	".php": PHP, ".phtml": PHP, ".inc": PHP,
	".py": Python,
	".js": JavaScript, ".mjs": JavaScript, ".cjs": JavaScript, ".jsx": JavaScript,
	".ts": JavaScript, ".mts": JavaScript, ".cts": JavaScript, ".tsx": JavaScript,
	".java": Java, ".jsp": Java, ".jspx": Java,
	".cs": CSharp, ".aspx": CSharp, ".ascx": CSharp, ".ashx": CSharp, ".asmx": CSharp,
	".master": CSharp, ".cshtml": CSharp,
	".rb": Ruby, ".erb": Ruby, ".rake": Ruby,
	".go": Go,
}

// LangFor returns the language of a file by its extension. A file with no
// listed extension has no deny-list and is never fixed.
func LangFor(name string) (Lang, bool) {
	l, ok := extensions[strings.ToLower(filepath.Ext(name))]
	return l, ok
}

// Size bounds. A larger file or diff is not sent and not accepted.
const (
	MaxSource = 256 << 10
	MaxDiff   = 256 << 10
	// maxLine is the longest line a diff may add. A longer one is treated
	// as packed code.
	maxLine = 400
)

var (
	// ErrFile means the file is not one this package will send or patch:
	// no base name, an unknown language, empty, too large, or not text.
	ErrFile = errors.New("codefix: file not eligible")
	// ErrBadFields means a case field is not a typed value.
	ErrBadFields = errors.New("codefix: invalid case field")
	// ErrConfig means the client has no key, no model id, or an endpoint
	// that is not HTTPS. No call is made.
	ErrConfig = errors.New("codefix: client not configured")
	// ErrResponse means the service answered with something other than
	// one finished assistant message.
	ErrResponse = errors.New("codefix: unusable response")
	// ErrRefused means the reply or the diff failed a check. Nothing of
	// it is kept. Every *Refusal matches it.
	ErrRefused = errors.New("codefix: refused")
	// ErrOverCap means the diff passed every other check and changes more
	// lines than the pack allows. It waits for an operator.
	ErrOverCap = errors.New("codefix: over the changed-line cap")
)

// Category says which check refused.
type Category string

const (
	NotADiff   Category = "not a diff"
	OtherFile  Category = "another file"
	NoApply    Category = "does not apply"
	MaskedLine Category = "masked value"
	Network    Category = "network call"
	Exec       Category = "process execution"
	Eval       Category = "eval or dynamic code"
	Include    Category = "new include or import"
	Write      Category = "file write"
	Obfuscated Category = "obfuscated literal"
)

// Refusal is the reason a reply or diff was refused. Reason is fixed text
// from this package. It never quotes the reply.
type Refusal struct {
	Category Category
	Reason   string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("codefix: refused: %s: %s", r.Category, r.Reason)
}

// Is makes every Refusal match ErrRefused.
func (r *Refusal) Is(target error) bool { return target == ErrRefused }

func refuse(c Category, reason string) error { return &Refusal{Category: c, Reason: reason} }

// Refuse returns the refusal of one check. The reason is fixed text of the
// caller; it never quotes a reply.
func Refuse(c Category, reason string) error { return refuse(c, reason) }

// CheckDiff reports whether diff is a unified diff of the file called name
// and of nothing else. It is the screen of a reply; it applies nothing.
func CheckDiff(name string, diff []byte) error {
	_, err := parseDiff(name, diff)
	return err
}

// File is the one file a case points at.
type File struct {
	// Name is the base name. It is what the model sees and what the diff
	// must name. The directory stays on the host.
	Name   string
	Lang   Lang
	Source []byte
}

// Check reports whether the file is one this package will send or patch.
func (f File) Check() error {
	if !baseName(f.Name) {
		return fmt.Errorf("%w: name", ErrFile)
	}
	if _, ok := denyLists[f.Lang]; !ok {
		return fmt.Errorf("%w: language", ErrFile)
	}
	if len(f.Source) == 0 || len(f.Source) > MaxSource {
		return fmt.Errorf("%w: size", ErrFile)
	}
	if !utf8.Valid(f.Source) || strings.IndexByte(string(f.Source), 0) >= 0 {
		return fmt.Errorf("%w: not text", ErrFile)
	}
	return nil
}

// baseName reports whether s is a plain file name: printable ASCII, no
// separator, no surrounding space.
func baseName(s string) bool {
	if s == "" || len(s) > 255 || s == "." || s == ".." || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

// Fields are the typed case fields sent with the file. The raw log line and
// the request that opened the case have no field here.
type Fields struct {
	// Rule is the signed pattern or check that opened the case.
	Rule string
	// Unit is the service the file belongs to.
	Unit string
	// Finding is the posture finding that names the file, if any.
	Finding string
	// Fix is the kind of fix the agent expects: one of Templates.
	Fix string
}

// Check reports whether every case field is a typed value.
func (f Fields) Check() error {
	for _, v := range []struct {
		name, value string
		required    bool
	}{{"rule", f.Rule, true}, {"unit", f.Unit, true}, {"finding", f.Finding, false}, {"fix", f.Fix, false}} {
		if v.value == "" && v.required || !typed(v.value) {
			return fmt.Errorf("%w: %s", ErrBadFields, v.name)
		}
	}
	if f.Fix != "" && !ValidTemplate(f.Fix) {
		return fmt.Errorf("%w: fix", ErrBadFields)
	}
	return nil
}

// typed reports whether s is an identifier or a unit name: no spaces, no
// control bytes, nothing that reads as a sentence.
func typed(s string) bool {
	if len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') && !strings.ContainsRune("._:@-", rune(c)) {
			return false
		}
	}
	return true
}

// Limits come from the signed pack and the operator.
type Limits struct {
	// MaxChangedLines is the pack's cap on added plus removed lines.
	// Zero means no fix is applied without an operator.
	MaxChangedLines int
	// OperatorApproved is set when an operator pressed the button for a
	// diff that was over the cap. It lifts the cap and nothing else.
	OperatorApproved bool
}

// Patch is a diff that passed Validate.
type Patch struct {
	// Result is the whole file with the diff applied.
	Result []byte
	// Added and Removed count the changed lines.
	Added, Removed int
	// AddedLines and RemovedLines are the changed lines themselves, in
	// order. Recognize reads them.
	AddedLines, RemovedLines []string
	// runs are the runs of changed lines, for RemovedCheck.
	runs []changeRun
}

// Validate checks a diff against the original file and returns the patched
// file. The checks are the agent's (SPEC.md section 11.1): the diff is a
// unified diff of file.Name and nothing else, it applies to the original,
// it adds nothing on the language's deny-list, and it stays within the cap.
//
// A diff that fails a check returns a *Refusal. A diff that passes every
// check and is over the cap returns ErrOverCap, so the caller can hold it for
// an operator and call again with OperatorApproved.
func Validate(file File, diff []byte, lim Limits) (*Patch, error) {
	if err := file.Check(); err != nil {
		return nil, err
	}
	hunks, err := parseDiff(file.Name, diff)
	if err != nil {
		return nil, err
	}
	result, added, removed, err := applyHunks(file.Source, hunks)
	if err != nil {
		return nil, err
	}
	if err := screen(file.Lang, string(file.Source), string(result), added); err != nil {
		return nil, err
	}
	if n := len(added) + removed; !lim.OperatorApproved && n > lim.MaxChangedLines {
		return nil, fmt.Errorf("%w: %d lines changed, cap %d", ErrOverCap, n, lim.MaxChangedLines)
	}
	var gone []string
	for _, h := range hunks {
		for _, l := range h.lines {
			if l.op == '-' {
				gone = append(gone, l.text)
			}
		}
	}
	return &Patch{Result: result, Added: len(added), Removed: removed, AddedLines: added, RemovedLines: gone, runs: runsOf(hunks)}, nil
}
