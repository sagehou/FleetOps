package restic_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDocumentedFlagsMatchImplementation keeps docs/BACKUP.md aligned with the two places that
// define an operator-visible flag name.
//
// A wrong name in the documentation is not cosmetic: following the page makes the Control Plane
// exit with "flag provided but not defined", so the off-host copy stays off while the operator
// believes it is configured. The test reads the real source text rather than restating the names,
// so a rename on either side fails here instead of in production.
func TestDocumentedFlagsMatchImplementation(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..", "..")
	controlPlaneMain, err := os.ReadFile(filepath.Join(repoRoot, "cmd", "fleetops-controlplane", "main.go"))
	if err != nil {
		t.Fatalf("read control plane main: %v", err)
	}
	engineSource, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatalf("read engine source: %v", err)
	}
	documented, err := os.ReadFile(filepath.Join(repoRoot, "docs", "BACKUP.md"))
	if err != nil {
		t.Fatalf("read docs/BACKUP.md: %v", err)
	}
	page := string(documented)

	// The Control Plane CLI flag declared for the Secret file.
	controlPlanePattern := regexp.MustCompile(`resticPasswordFile := fs\.[A-Za-z]+\("(restic-[a-z0-9-]+)"`)
	controlPlaneMatch := controlPlanePattern.FindStringSubmatch(string(controlPlaneMain))
	if controlPlaneMatch == nil {
		t.Fatal("could not locate the Secret-file flag in cmd/fleetops-controlplane/main.go")
	}
	// The restic argv element passed immediately after --repo in the fixed global prefix.
	argvPattern := regexp.MustCompile(`"--repo",\s*e\.backend\.Repository\(\),\s*"(--[a-z0-9-]+)",\s*e\.passwordFile`)
	argvMatch := argvPattern.FindStringSubmatch(string(engineSource))
	if argvMatch == nil {
		t.Fatal("could not locate the Secret-file argv element in internal/backup/restic/engine.go")
	}

	controlPlaneFlag := "--" + controlPlaneMatch[1]
	resticFlag := argvMatch[1]
	if controlPlaneFlag == resticFlag {
		t.Fatalf("the Control Plane flag and the restic argv flag are both %q; they must differ", controlPlaneFlag)
	}
	// Requiring a delimiter matters: "--restic-password-file" contains "--password-file", so a
	// bare substring check would let a missing restic argv flag look documented.
	for _, flag := range []string{controlPlaneFlag, resticFlag} {
		if !strings.Contains(page, "`"+flag+"`") && !strings.Contains(page, flag+" ") {
			t.Errorf("docs/BACKUP.md does not document %q as a standalone flag", flag)
		}
	}
	// The name this page used before the flags were aligned. Keeping the check makes a
	// half-finished rename fail here instead of at an operator's first start.
	for _, stale := range []string{"--restic-passphrase-file", "--passphrase-file"} {
		if strings.Contains(page, stale) {
			t.Errorf("docs/BACKUP.md still names %q, which the implementation does not define", stale)
		}
	}
}
