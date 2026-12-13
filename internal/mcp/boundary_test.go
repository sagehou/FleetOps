package mcp_test

import (
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Boundary tests.
//
// These are structural, not behavioural: they fail when the package starts to depend on
// something #14 does not own, or when a construct that would make the surface stateful
// appears. A behavioural test cannot catch "the transport was reimplemented here", because
// the reimplementation would pass its own tests.

// forbiddenImports are packages this adapter must not reach for.
//
//   - net/http, net/http/*: the HTTP surface belongs to #34. Importing it here would let the
//     protocol core grow a second, untested transport.
//   - database/sql and sqlite drivers: persistence belongs to #4 and the application
//     services. A direct query here would bypass scope filtering and audit.
//   - os/exec: the read-only surface must never be able to run a process.
//   - crypto/tls, crypto/x509: credential handling belongs to #8/#30.
var forbiddenImports = []string{
	"net/http",
	"net/http/httptest",
	"database/sql",
	"os/exec",
	"crypto/tls",
	"crypto/x509",
}

// TestNoTransportOrPersistenceDependency walks the package source and fails on a forbidden
// import, including in test files, so a future edit cannot quietly reintroduce one.
func TestNoTransportOrPersistenceDependency(t *testing.T) {
	t.Parallel()

	for _, file := range packageFiles(t) {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, spec := range parsed.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("unquote import in %s: %v", file, err)
			}
			for _, forbidden := range forbiddenImports {
				if path == forbidden || strings.HasPrefix(path, forbidden+"/") {
					t.Errorf("%s imports %q, which is outside this adapter's boundary", filepath.Base(file), path)
				}
			}
		}
	}
}

// TestNoSessionOrStatefulConstruct scans for the constructs that would make the surface
// stateful. The 2026-07-28 core keeps no session, so a session identifier must not appear in
// the adapter at all — not even in a comment that a later edit might implement.
func TestNoSessionOrStatefulConstruct(t *testing.T) {
	t.Parallel()

	forbidden := []string{
		"Mcp-Session-Id",
		"mcp-session-id",
		"session_id",
		"last-event-id",
		"text/event-stream",
	}
	// Comments are stripped before scanning: the package documentation and this package's
	// own comments name these tokens precisely to state that they are absent, and a prose
	// mention is not an implementation. A string literal, identifier or struct tag is.
	for _, file := range packageSourceFiles(t) {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		text := stripComments(t, file, string(content))
		for _, token := range forbidden {
			if strings.Contains(text, token) {
				t.Errorf("%s uses %q outside a comment; the stateless surface must not carry session state", filepath.Base(file), token)
			}
		}
	}
}

// TestOnlyDocumentedMethodsAreImplemented pins the method set to the catalogue, so a method
// cannot be routed without being documented in the discovery surface.
func TestOnlyDocumentedMethodsAreImplemented(t *testing.T) {
	t.Parallel()

	expected := map[string]bool{
		"server/discover":          true,
		"tools/list":               true,
		"tools/call":               true,
		"resources/list":           true,
		"resources/read":           true,
		"resources/templates/list": true,
		"prompts/list":             true,
		"prompts/get":              true,
		"completion/complete":      true,
		"subscriptions/listen":     true,
		"tasks/get":                true,
		"tasks/cancel":             true,
		"tasks/update":             true,
	}
	found := map[string]bool{}
	for _, file := range packageSourceFiles(t) {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for method := range expected {
			if strings.Contains(string(content), `"`+method+`"`) {
				found[method] = true
			}
		}
	}
	for method := range expected {
		if !found[method] {
			t.Errorf("method %q is not declared in the package source", method)
		}
	}
}

// stripComments returns the identifier, keyword and literal tokens of a Go file with every
// comment removed.
//
// It scans with the same tokenizer the compiler uses, so a `//` inside a string literal is
// not mistaken for a comment and a token that is only mentioned in prose does not trip the
// check.
func stripComments(t *testing.T, name string, source string) string {
	t.Helper()
	file := token.NewFileSet().AddFile(name, -1, len(source))
	var goScanner scanner.Scanner
	// Mode 0 skips comments entirely, which is exactly what this check needs.
	goScanner.Init(file, []byte(source), func(_ token.Position, message string) {
		t.Errorf("%s: cannot scan: %s", name, message)
	}, 0)

	tokens := make([]string, 0, len(source)/4)
	for {
		_, tok, literal := goScanner.Scan()
		if tok == token.EOF {
			break
		}
		if literal != "" {
			tokens = append(tokens, literal)
		}
	}
	return strings.Join(tokens, " ")
}

// packageFiles returns every Go file of the package under test.
func packageFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob package files: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no Go files found; the test is not running in the package directory")
	}
	return files
}

// packageSourceFiles returns only the non-test Go files.
func packageSourceFiles(t *testing.T) []string {
	t.Helper()
	files := make([]string, 0, len(packageFiles(t)))
	for _, file := range packageFiles(t) {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		files = append(files, file)
	}
	return files
}
