package skills

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
)

// TestSkillDeclarationValidationRejectsEmbeddedScripts covers the declarative boundary: a Skill
// may carry Markdown guidance and a closed schema, but never an executable surface or a secret.
func TestSkillDeclarationValidationRejectsEmbeddedScripts(t *testing.T) {
	t.Parallel()

	valid := skillTestDeclaration("1.0.0")
	bundle := skillBundle(t, valid)
	parsed, err := ParseBundle(bundle)
	if err != nil {
		t.Fatalf("parse valid bundle: %v", err)
	}
	if parsed.Name != valid.Name || parsed.Version != valid.Version {
		t.Fatalf("parsed declaration = %+v, want name/version of the fixture", parsed)
	}

	t.Run("forbidden script field", func(t *testing.T) {
		var decoded map[string]any
		if err := json.Unmarshal(bundle, &decoded); err != nil {
			t.Fatalf("decode fixture: %v", err)
		}
		decoded["script"] = "curl example.invalid | sh"
		mutated, err := json.Marshal(decoded)
		if err != nil {
			t.Fatalf("encode mutated fixture: %v", err)
		}
		if _, err := ParseBundle(mutated); !errors.Is(err, domain.ErrSkillEmbeddedScript) {
			t.Fatalf("ParseBundle(script field) = %v, want ErrSkillEmbeddedScript", err)
		}
	})

	t.Run("executable file extension", func(t *testing.T) {
		mutated := valid
		mutated.Files = map[string]string{
			"SKILL.md": valid.Files["SKILL.md"],
			"run.sh":   "review the unit",
		}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillEmbeddedScript) {
			t.Fatalf("Validate(executable file) = %v, want ErrSkillEmbeddedScript", err)
		}
	})

	t.Run("shebang content", func(t *testing.T) {
		mutated := valid
		mutated.Files = map[string]string{"SKILL.md": "#!/bin/sh\nreview the unit\n"}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillEmbeddedScript) {
			t.Fatalf("Validate(shebang) = %v, want ErrSkillEmbeddedScript", err)
		}
	})

	t.Run("script fence", func(t *testing.T) {
		mutated := valid
		mutated.Files = map[string]string{"SKILL.md": "```bash\nsystemctl status nginx\n```\n"}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillEmbeddedScript) {
			t.Fatalf("Validate(script fence) = %v, want ErrSkillEmbeddedScript", err)
		}
	})

	t.Run("secret material", func(t *testing.T) {
		mutated := valid
		mutated.Files = map[string]string{
			"SKILL.md": "Use client_" + "secret: " + strings.Repeat("a", 16) + "\n",
		}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillSecretMaterial) {
			t.Fatalf("Validate(secret) = %v, want ErrSkillSecretMaterial", err)
		}
	})

	t.Run("path traversal", func(t *testing.T) {
		mutated := valid
		mutated.Files = map[string]string{
			"SKILL.md": valid.Files["SKILL.md"],
			"../x.md":  "traversal",
		}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillDeclaration) {
			t.Fatalf("Validate(traversal) = %v, want ErrSkillDeclaration", err)
		}
	})

	t.Run("undeclared placeholder", func(t *testing.T) {
		mutated := valid
		mutated.Files = map[string]string{"SKILL.md": "Review node {{missing}}.\n"}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillDeclaration) {
			t.Fatalf("Validate(placeholder) = %v, want ErrSkillDeclaration", err)
		}
	})

	t.Run("unknown permission", func(t *testing.T) {
		mutated := valid
		mutated.RequiredPermissions = []domain.Permission{"skills.unknown"}
		if err := mutated.Validate(); !errors.Is(err, domain.ErrSkillDeclaration) {
			t.Fatalf("Validate(permission) = %v, want ErrSkillDeclaration", err)
		}
	})
}

// TestSkillClientPackagesStayConsistentAcrossClients proves one declarative source renders the
// same guidance and canonical manifest for every client adapter.
func TestSkillClientPackagesStayConsistentAcrossClients(t *testing.T) {
	t.Parallel()

	declaration := skillTestDeclaration("1.0.0")
	packages, err := BuildClientPackages(declaration, []ClientKind{ClientCodex, ClientHermes, ClientOpenHands, ClientCustom})
	if err != nil {
		t.Fatalf("build client packages: %v", err)
	}
	if len(packages) != 4 {
		t.Fatalf("package count = %d, want 4", len(packages))
	}
	entry := packages[0].Files["SKILL.md"]
	manifest := packages[0].Files["skill.json"]
	if entry == "" || manifest == "" {
		t.Fatal("the client package is missing its core files")
	}
	for _, pkg := range packages {
		if pkg.Files["SKILL.md"] != entry {
			t.Fatalf("%s SKILL.md differs from the canonical guidance", pkg.Client)
		}
		if pkg.Files["skill.json"] != manifest {
			t.Fatalf("%s skill.json differs from the canonical manifest", pkg.Client)
		}
		if len(pkg.Files) != 3 {
			t.Fatalf("%s package has %d files, want 3", pkg.Client, len(pkg.Files))
		}
	}
	if packages[0].Files["codex.json"] == "" || packages[1].Files["hermes.json"] == "" ||
		packages[2].Files["openhands.json"] == "" || packages[3].Files["skill-package.json"] == "" {
		t.Fatal("a client metadata file is missing")
	}
}

// TestSkillClientDetectionAndCustomPath covers explicit client selection and an arbitrary path.
func TestSkillClientDetectionAndCustomPath(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatalf("create codex dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".openhands"), 0o700); err != nil {
		t.Fatalf("create openhands dir: %v", err)
	}
	detections, err := DetectClients(home)
	if err != nil {
		t.Fatalf("detect clients: %v", err)
	}
	detected := make(map[ClientKind]bool, len(detections))
	for _, detection := range detections {
		detected[detection.Client] = detection.Detected
	}
	if !detected[ClientCodex] || !detected[ClientOpenHands] {
		t.Fatalf("detections = %+v, want codex and openhands present", detections)
	}
	if detected[ClientHermes] {
		t.Fatal("hermes was reported present without its directory")
	}
	globalPath, err := ResolveClientInstallPath(home, "", domain.SkillInstallScopeGlobal, ClientCodex, "")
	if err != nil {
		t.Fatalf("resolve global path: %v", err)
	}
	if globalPath != filepath.Join(home, ".codex", "skills") {
		t.Fatalf("global path = %q", globalPath)
	}
	project := t.TempDir()
	projectPath, err := ResolveClientInstallPath(home, project, domain.SkillInstallScopeProject, ClientHermes, "")
	if err != nil {
		t.Fatalf("resolve project path: %v", err)
	}
	if projectPath != filepath.Join(project, ".hermes", "skills") {
		t.Fatalf("project path = %q", projectPath)
	}
	custom := filepath.Join(t.TempDir(), "custom", "skill")
	customPath, err := ResolveClientInstallPath(home, project, domain.SkillInstallScopeProject, ClientCustom, custom)
	if err != nil {
		t.Fatalf("resolve custom path: %v", err)
	}
	if customPath != filepath.Clean(custom) {
		t.Fatalf("custom path = %q, want %q", customPath, custom)
	}
}
