package domain_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestBusinessLayerHasNoInfrastructureImports enforces the Issue #3 rule that the business
// layer never depends on HTTP handlers, a SQLite driver or the MCP SDK.
//
// It parses imports rather than reading source text so a comment or a string literal cannot
// make the check pass or fail by accident. New infrastructure imports must fail here, which
// keeps the "adapters call services" boundary from eroding over time.
func TestBusinessLayerHasNoInfrastructureImports(t *testing.T) {
	forbiddenPrefixes := []string{
		"net/http",  // HTTP handlers belong to adapters
		"net/url",   // request parsing belongs to adapters
		"database/sql",
		"modernc.org/sqlite",
		"github.com/mattn/go-sqlite3",
		"github.com/modelcontextprotocol",
		"github.com/oapi-codegen",
		"encoding/json", // wire encoding is an adapter concern, not a domain rule
	}
	forbiddenExact := map[string]string{
		"net/http": "HTTP handlers are adapters, not business rules",
	}

	packages := []string{"internal/domain", "internal/app"}
	for _, pkgDir := range packages {
		root := filepath.Join(repoRoot(t), pkgDir)
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			if strings.HasSuffix(path, "_test.go") {
				// Test files may inspect the package from outside.
				return nil
			}
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				for _, forbidden := range forbiddenPrefixes {
					if importPath == forbidden || strings.HasPrefix(importPath, forbidden+"/") {
						t.Errorf("%s imports forbidden package %q (%s)", path, importPath, forbiddenExact[forbidden])
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", pkgDir, err)
		}
	}
}

// TestDomainImportsOnlyStandardLibraryAndContract narrows the allowlist: the domain may depend
// on the generated contract vocabulary and the standard library, nothing else.
func TestDomainImportsOnlyStandardLibraryAndContract(t *testing.T) {
	allowedOwn := "github.com/sagehou/fleetops/internal/domain/contract"
	root := filepath.Join(repoRoot(t), "internal/domain")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			if importPath == allowedOwn || !strings.Contains(importPath, ".") {
				continue
			}
			t.Errorf("%s imports non-stdlib package %q; the domain may only depend on the contract vocabulary", path, importPath)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk domain: %v", err)
	}
}

// repoRoot finds the module root from the test's working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	// Tests run in the package directory, so two levels up is the module root.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}
