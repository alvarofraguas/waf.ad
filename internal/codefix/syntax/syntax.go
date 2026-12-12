// Package syntax is the language's own syntax check of SPEC.md section
// 11.1, kept apart from package codefix because it reaches the command
// runner, which the notifier half of the binary must not link.
package syntax

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/codefix"
)

// ErrNoSyntaxCheck means there is no syntax check for the file. Section
// 11.1 applies a fix only when the check passes, so such a file is not fixed
// automatically.
var ErrNoSyntaxCheck = errors.New("codefix: no syntax check for this file")

// Command returns the language's own syntax check for the file at
// path as one command: separate arguments, never a shell line. Each language
// is one fixed template. The caller supplies only the path.
//
// project is the .NET project the pack names for the site. C# has no
// single-file check, so without a project there is none.
func Command(lang codefix.Lang, path, project string) (attach.Command, error) {
	if !filepath.IsAbs(path) {
		return attach.Command{}, fmt.Errorf("%w: path is not absolute", codefix.ErrFile)
	}
	switch lang {
	case codefix.PHP:
		return attach.Command{Argv: []string{"php", "-l", path}}, nil
	case codefix.Python:
		return attach.Command{Argv: []string{"python3", "-m", "py_compile", path}}, nil
	case codefix.JavaScript:
		// node checks JavaScript. It has no check for TypeScript.
		switch strings.ToLower(filepath.Ext(path)) {
		case ".js", ".mjs", ".cjs":
			return attach.Command{Argv: []string{"node", "--check", path}}, nil
		}
	case codefix.Ruby:
		if strings.EqualFold(filepath.Ext(path), ".erb") {
			break
		}
		return attach.Command{Argv: []string{"ruby", "-c", path}}, nil
	case codefix.Go:
		return attach.Command{Argv: []string{"gofmt", "-e", "-l", path}}, nil
	case codefix.CSharp:
		if project == "" {
			break
		}
		if !filepath.IsAbs(project) {
			return attach.Command{}, fmt.Errorf("%w: project path is not absolute", codefix.ErrFile)
		}
		// --no-restore: the build fetches nothing.
		return attach.Command{Argv: []string{"dotnet", "build", "--nologo", "--no-restore", project}}, nil
	}
	return attach.Command{}, ErrNoSyntaxCheck
}

// Check runs the syntax check through r. The agent's runner executes
// it. A test's runner records it.
func Check(ctx context.Context, r attach.Runner, lang codefix.Lang, path, project string) error {
	c, err := Command(lang, path, project)
	if err != nil {
		return err
	}
	return r.Run(ctx, c)
}
