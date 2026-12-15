package skills

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ClientKind is one supported Skill client package format.
type ClientKind string

// Supported client package kinds.
const (
	// ClientCodex is the Codex Skills directory format.
	ClientCodex ClientKind = "codex"
	// ClientHermes is the Hermes Skills directory format.
	ClientHermes ClientKind = "hermes"
	// ClientOpenHands is the OpenHands Skills directory format.
	ClientOpenHands ClientKind = "openhands"
	// ClientCustom is an explicit user-selected directory with the generic package format.
	ClientCustom ClientKind = "custom"
)

// ClientDetection is one auto-detection result shown to an operator for explicit selection.
type ClientDetection struct {
	Client    ClientKind
	Directory string
	Detected  bool
}

// ClientPackage is one rendered client directory. The declarative SKILL.md and canonical
// skill.json are identical across clients; only the client metadata file differs.
type ClientPackage struct {
	Client ClientKind
	Name   string
	Files  map[string]string
}

// SupportedClients lists the client adapters in stable order.
func SupportedClients() []ClientKind {
	return []ClientKind{ClientCodex, ClientHermes, ClientOpenHands, ClientCustom}
}

// ValidateClient checks one client selector.
func ValidateClient(client ClientKind) error {
	switch client {
	case ClientCodex, ClientHermes, ClientOpenHands, ClientCustom:
		return nil
	default:
		return fmt.Errorf("%w: unknown skill client %q", domain.ErrSkillDeclaration, client)
	}
}

func clientDirectory(client ClientKind) string {
	switch client {
	case ClientCodex:
		return ".codex"
	case ClientHermes:
		return ".hermes"
	case ClientOpenHands:
		return ".openhands"
	default:
		return ""
	}
}

func clientMetadataName(client ClientKind) string {
	switch client {
	case ClientCodex:
		return "codex.json"
	case ClientHermes:
		return "hermes.json"
	case ClientOpenHands:
		return "openhands.json"
	default:
		return "skill-package.json"
	}
}

// DetectClients checks the user-level directories of every supported client. Detection is
// advisory: installation still requires an explicit client selection or custom path.
func DetectClients(home string) ([]ClientDetection, error) {
	home = strings.TrimSpace(home)
	if home == "" || !filepath.IsAbs(home) {
		return nil, fmt.Errorf("%w: a home directory is required for client detection", domain.ErrSkillDeclaration)
	}
	results := make([]ClientDetection, 0, len(SupportedClients()))
	for _, client := range SupportedClients() {
		if client == ClientCustom {
			continue
		}
		directory := filepath.Join(home, clientDirectory(client))
		info, err := os.Stat(directory)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("detect skill client %s: %w", client, err)
		}
		results = append(results, ClientDetection{
			Client: client, Directory: directory, Detected: err == nil && info.IsDir(),
		})
	}
	return results, nil
}

// ResolveClientInstallPath resolves the default global, project or arbitrary custom directory.
func ResolveClientInstallPath(home, project string, scope domain.SkillInstallScope, client ClientKind, custom string) (string, error) {
	if custom != "" {
		if !filepath.IsAbs(custom) {
			return "", fmt.Errorf("%w: a custom skill path must be absolute", domain.ErrSkillDeclaration)
		}
		return filepath.Clean(custom), nil
	}
	if err := ValidateClient(client); err != nil {
		return "", err
	}
	if client == ClientCustom {
		return "", fmt.Errorf("%w: the custom client requires an explicit path", domain.ErrSkillDeclaration)
	}
	root := ""
	switch scope {
	case domain.SkillInstallScopeGlobal:
		root = strings.TrimSpace(home)
	case domain.SkillInstallScopeProject:
		root = strings.TrimSpace(project)
	default:
		return "", fmt.Errorf("%w: unknown skill install scope %q", domain.ErrSkillDeclaration, scope)
	}
	if root == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("%w: an absolute root directory is required for this installation scope", domain.ErrSkillDeclaration)
	}
	return filepath.Join(root, clientDirectory(client), "skills"), nil
}

// BuildClientPackages renders the same declarative source for several clients. The core files are
// byte-identical; the metadata file names differ only in their client label.
func BuildClientPackages(declaration domain.SkillDeclaration, clients []ClientKind) ([]ClientPackage, error) {
	if len(clients) == 0 {
		return nil, fmt.Errorf("%w: at least one client must be selected", domain.ErrSkillDeclaration)
	}
	bundle, err := EncodeBundle(declaration)
	if err != nil {
		return nil, err
	}
	entry := declaration.Files[declaration.Entry]
	packages := make([]ClientPackage, 0, len(clients))
	for _, client := range clients {
		if err := ValidateClient(client); err != nil {
			return nil, err
		}
		metadata, err := json.MarshalIndent(struct {
			Schema        string                  `json:"schema"`
			Client        ClientKind              `json:"client"`
			Name          string                  `json:"name"`
			Version       string                  `json:"version"`
			Entry         string                  `json:"entry"`
			ContentSHA256 string                  `json:"content_sha256"`
			Source        domain.SkillSource      `json:"source"`
			Parameters    []domain.SkillParameter `json:"parameters"`
		}{
			Schema: domain.SkillSchemaV1, Client: client, Name: declaration.Name,
			Version: declaration.Version, Entry: declaration.Entry,
			ContentSHA256: SHA256Hex(bundle), Source: declaration.Source,
			Parameters: declaration.Parameters,
		}, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode client skill metadata: %w", err)
		}
		packages = append(packages, ClientPackage{
			Client: client,
			Name:   declaration.Name,
			Files: map[string]string{
				"SKILL.md":                 entry,
				"skill.json":               string(bundle),
				clientMetadataName(client): string(metadata) + "\n",
			},
		})
	}
	return packages, nil
}
