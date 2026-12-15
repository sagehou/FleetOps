package mcpclient

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ProfileID identifies one supported MCP client.
type ProfileID string

// The client profiles Issue #39 supports. The value is stable: it is stored in the local state
// file, in the server-side record and in the generated `fleetops` metadata block, so renaming one
// would make an existing installation unrecognisable.
const (
	ProfileCodex         ProfileID = "codex"
	ProfileHermes        ProfileID = "hermes"
	ProfileOpenHands     ProfileID = "openhands"
	ProfileClaudeDesktop ProfileID = "claude_desktop"
	ProfileCursor        ProfileID = "cursor"
	ProfileGeneric       ProfileID = "generic"
)

// Format is the configuration file syntax of a profile.
type Format string

// The two syntaxes the merger implements.
const (
	FormatJSON Format = "json"
	FormatTOML Format = "toml"
)

// Profile describes one MCP client the package can configure.
type Profile struct {
	// ID is the stable profile identifier.
	ID ProfileID
	// DisplayName is the client name shown to an operator. It is a proper noun, not translated.
	DisplayName string
	// Format is the syntax of the configuration file.
	Format Format
	// EntryContainer is the mapping that holds MCP servers in a JSON profile, or the TOML table
	// prefix. FleetOps never writes outside its own entry inside this container.
	EntryContainer string
	// DefaultPaths maps a GOOS value to the default configuration path. A path may start with
	// "~/" (the user's home directory) or "%APPDATA%/" on Windows.
	DefaultPaths map[string]string
	// TokenEnvVar is the environment variable a static-token entry references.
	TokenEnvVar string
	// SecretEnvVar is the environment variable an OAuth client entry references.
	SecretEnvVar string
	// Notes are short, non-secret instructions shown next to the generated snippet.
	Notes []string
}

// profiles is the ordered catalogue. The order is the display order in Web and CLI.
var profiles = []Profile{
	{
		ID:             ProfileCodex,
		DisplayName:    "Codex",
		Format:         FormatTOML,
		EntryContainer: "mcp_servers",
		DefaultPaths: map[string]string{
			"linux":   "~/.codex/config.toml",
			"darwin":  "~/.codex/config.toml",
			"windows": "%USERPROFILE%/.codex/config.toml",
		},
		TokenEnvVar:  "FLEETOPS_MCP_TOKEN",
		SecretEnvVar: "FLEETOPS_MCP_CLIENT_SECRET",
		Notes: []string{
			"Codex reads ~/.codex/config.toml at startup; restart Codex after changing it.",
			"Export FLEETOPS_MCP_TOKEN in the shell that starts Codex, or load it from the keystore.",
		},
	},
	{
		ID:             ProfileHermes,
		DisplayName:    "Hermes",
		Format:         FormatJSON,
		EntryContainer: "mcpServers",
		DefaultPaths: map[string]string{
			"linux":   "~/.config/hermes/mcp.json",
			"darwin":  "~/Library/Application Support/Hermes/mcp.json",
			"windows": "%APPDATA%/Hermes/mcp.json",
		},
		TokenEnvVar:  "FLEETOPS_MCP_TOKEN",
		SecretEnvVar: "FLEETOPS_MCP_CLIENT_SECRET",
		Notes: []string{
			"Hermes rereads mcp.json when a session starts.",
			"Keep the file readable only by your account; it contains no secret but names your credential.",
		},
	},
	{
		ID:             ProfileOpenHands,
		DisplayName:    "OpenHands",
		Format:         FormatTOML,
		EntryContainer: "mcp",
		DefaultPaths: map[string]string{
			"linux":   "~/.openhands/config.toml",
			"darwin":  "~/.openhands/config.toml",
			"windows": "%USERPROFILE%/.openhands/config.toml",
		},
		TokenEnvVar:  "FLEETOPS_MCP_TOKEN",
		SecretEnvVar: "FLEETOPS_MCP_CLIENT_SECRET",
		Notes: []string{
			"OpenHands merges [mcp.fleetops] with any other server tables in the same file.",
			"Set --config-path when your OpenHands profile lives elsewhere.",
		},
	},
	{
		ID:             ProfileClaudeDesktop,
		DisplayName:    "Claude Desktop",
		Format:         FormatJSON,
		EntryContainer: "mcpServers",
		DefaultPaths: map[string]string{
			"linux":   "~/.config/Claude/claude_desktop_config.json",
			"darwin":  "~/Library/Application Support/Claude/claude_desktop_config.json",
			"windows": "%APPDATA%/Claude/claude_desktop_config.json",
		},
		TokenEnvVar:  "FLEETOPS_MCP_TOKEN",
		SecretEnvVar: "FLEETOPS_MCP_CLIENT_SECRET",
		Notes: []string{
			"Claude Desktop must be restarted after its configuration changes.",
			"The entry keeps every other mcpServers entry untouched.",
		},
	},
	{
		ID:             ProfileCursor,
		DisplayName:    "Cursor",
		Format:         FormatJSON,
		EntryContainer: "mcpServers",
		DefaultPaths: map[string]string{
			"linux":   "~/.cursor/mcp.json",
			"darwin":  "~/.cursor/mcp.json",
			"windows": "%USERPROFILE%/.cursor/mcp.json",
		},
		TokenEnvVar:  "FLEETOPS_MCP_TOKEN",
		SecretEnvVar: "FLEETOPS_MCP_CLIENT_SECRET",
		Notes: []string{
			"Cursor reloads mcp.json on window reload.",
			"A project-level .cursor/mcp.json takes precedence; pass --config-path to manage that copy.",
		},
	},
	{
		ID:             ProfileGeneric,
		DisplayName:    "Generic MCP client",
		Format:         FormatJSON,
		EntryContainer: "mcpServers",
		DefaultPaths: map[string]string{
			"linux":   "~/.config/fleetops/mcp.json",
			"darwin":  "~/Library/Application Support/FleetOps/mcp.json",
			"windows": "%APPDATA%/FleetOps/mcp.json",
		},
		TokenEnvVar:  "FLEETOPS_MCP_TOKEN",
		SecretEnvVar: "FLEETOPS_MCP_CLIENT_SECRET",
		Notes: []string{
			"The generic profile is the plain mcpServers JSON shape any MCP client can read.",
		},
	},
}

// Profiles returns the supported profiles in display order.
func Profiles() []Profile {
	out := make([]Profile, len(profiles))
	copy(out, profiles)
	return out
}

// ProfileIDs returns the supported identifiers in display order.
func ProfileIDs() []ProfileID {
	out := make([]ProfileID, 0, len(profiles))
	for _, profile := range profiles {
		out = append(out, profile.ID)
	}
	return out
}

// ErrUnknownProfile reports an identifier this build does not support.
var ErrUnknownProfile = errors.New("mcpclient: the client profile is not supported")

// LookupProfile resolves one profile by identifier. The comparison is exact: a profile id is a
// stable stored value, so accepting a case-folded spelling would make two installations disagree.
func LookupProfile(id ProfileID) (Profile, error) {
	for _, profile := range profiles {
		if profile.ID == id {
			return profile, nil
		}
	}
	return Profile{}, fmt.Errorf("%w: %q", ErrUnknownProfile, string(id))
}

// ResolveConfigPath returns the default configuration path of one profile for a GOOS.
//
// home is the user's home directory. An unknown GOOS falls back to the Linux path rather than
// guessing: the caller passes runtime.GOOS in production and a fixture value in tests.
func ResolveConfigPath(profile Profile, goos, home string) (string, error) {
	if strings.TrimSpace(home) == "" {
		return "", errors.New("mcpclient: the home directory is required")
	}
	pattern, ok := profile.DefaultPaths[goos]
	if !ok {
		pattern, ok = profile.DefaultPaths["linux"]
	}
	if !ok {
		return "", fmt.Errorf("%w: no default path for %q", ErrUnknownProfile, string(profile.ID))
	}
	var expanded string
	switch {
	case strings.HasPrefix(pattern, "~/"):
		expanded = filepath.Join(home, pattern[2:])
	case strings.HasPrefix(pattern, "%APPDATA%/"):
		expanded = filepath.Join(home, "AppData", "Roaming", pattern[len("%APPDATA%/"):])
	case strings.HasPrefix(pattern, "%USERPROFILE%/"):
		expanded = filepath.Join(home, pattern[len("%USERPROFILE%/"):])
	default:
		expanded = pattern
	}
	return filepath.Clean(expanded), nil
}

// entryTableName is the TOML table or JSON key path FleetOps owns for one alias, for example
// "mcp_servers.prod". The alias is the entry key, so one client file can hold several FleetOps
// instances without inventing a second naming scheme.
func (p Profile) entryTableName(alias string) string {
	return p.EntryContainer + "." + alias
}

// scopePattern validates one requested permission/scope value. It mirrors the permission
// vocabulary (`mcp.read`, `nodes.read`, ...): lowercase segments joined by dots.
func validateScope(value string) error {
	if value == "" || len(value) > 64 {
		return errors.New("mcpclient: a scope name must be 1..64 characters")
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= '0' && char <= '9':
		case char == '.', char == '_', char == '-':
		default:
			return fmt.Errorf("mcpclient: the scope %q contains an unsupported character", value)
		}
	}
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return fmt.Errorf("mcpclient: the scope %q must not start or end with a dot", value)
	}
	return nil
}

// NormalizeScopes validates, trims and de-duplicates a scope list. The output is sorted so the
// generated entry is deterministic: two generations of the same request must render byte-identical
// configuration, otherwise a freshness check would report a change that did not happen.
func NormalizeScopes(scopes []string) ([]string, error) {
	if len(scopes) > 32 {
		return nil, errors.New("mcpclient: at most 32 scopes may be requested")
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		trimmed := strings.TrimSpace(scope)
		if err := validateScope(trimmed); err != nil {
			return nil, err
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out, nil
}

// ErrInvalidAlias reports an alias that is not a safe single path/table segment.
var ErrInvalidAlias = errors.New("mcpclient: the alias is not valid")

// ValidateAlias checks the alias that names one FleetOps instance inside a client configuration.
//
// The alias is used as a TOML table segment and as a keystore entry name, so it is restricted to
// lowercase ASCII letters, digits and hyphens. That keeps it quotable without escaping, keeps it
// out of the injected-syntax surface and makes a typo obvious.
func ValidateAlias(alias string) error {
	if alias == "" || len(alias) > 32 {
		return fmt.Errorf("%w: an alias must be 1..32 characters", ErrInvalidAlias)
	}
	if alias[0] == '-' || alias[len(alias)-1] == '-' {
		return fmt.Errorf("%w: an alias must not start or end with a hyphen", ErrInvalidAlias)
	}
	for _, char := range alias {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= '0' && char <= '9':
		case char == '-':
		default:
			return fmt.Errorf("%w: only lowercase letters, digits and hyphens are accepted", ErrInvalidAlias)
		}
	}
	return nil
}

// SecretName returns the keystore entry name for one alias. Rotating the entry never renames it,
// so a client that reads the name from the generated configuration keeps working.
func SecretName(alias string) string {
	return "mcp-" + alias
}
