package mcpclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// AuthKind is the authentication profile a generated entry uses.
type AuthKind string

// The two credential kinds Issue #37 issues.
const (
	// AuthStaticToken presents one long-lived `fms_` bearer token.
	AuthStaticToken AuthKind = "static_token"
	// AuthOAuthClient exchanges a client id/secret for a short-lived `fmo_` access token.
	AuthOAuthClient AuthKind = "oauth_client"
)

// TransportStreamableHTTP is the MCP transport the endpoint implements (#34). The deprecated
// HTTP+SSE transport is not offered: the server refuses it.
const TransportStreamableHTTP = "streamable_http"

// Target is one requested client configuration.
type Target struct {
	// Alias names this FleetOps instance inside the client configuration. Multiple aliases let
	// one client reach several FleetOps deployments independently.
	Alias string
	// Profile selects the client syntax and default path.
	Profile ProfileID
	// ConfigPath overrides the profile default.
	ConfigPath string
	// Endpoint is the browser-visible MCP endpoint, for example
	// https://fleetops.example.test/mcp. HTTP is accepted only for a loopback host.
	Endpoint string
	// Issuer is the credential issuer bound at creation. Empty derives it from the endpoint
	// origin, which is what a default `--public-origin` deployment binds.
	Issuer string
	// Auth is the credential kind the entry presents.
	Auth AuthKind
	// CredentialRef is the public credential identifier (an `fmcid_` client id) or an operator
	// label. It is never a secret.
	CredentialRef string
	// Scopes are the permissions the client needs, for example mcp.read.
	Scopes []string
	// ContractVersion is the MCP contract revision the snippet was generated for.
	ContractVersion string
}

// Artifact is one generated, secret-free configuration entry plus what an operator needs to
// paste it and to provision the referenced secret.
type Artifact struct {
	// Alias, Profile, Format and Path echo the target after validation.
	Alias       string
	Profile     ProfileID
	DisplayName string
	Format      Format
	Path        string
	// Table is the TOML table or JSON key path FleetOps owns.
	Table string
	// Snippet is the entry rendered in the profile's syntax. It never contains a secret.
	Snippet string
	// Entry is the JSON-shaped form of the same entry, used by the JSON merger.
	Entry map[string]any
	// Version is the contract revision this artifact targets.
	Version string
	// Auth is the credential kind the entry presents.
	Auth AuthKind
	// SecretRef is the keystore reference the operator provisioned the value under.
	SecretRef string
	// TokenEnv is the environment variable the snippet interpolates.
	TokenEnv string
	// Warnings are non-secret operator notes.
	Warnings []string
}

// ValidateEndpoint normalizes and validates an MCP endpoint URL.
//
// HTTPS is required because the bearer value crosses the network. `http://` is accepted for a
// loopback host only: a local test deployment is a legitimate exception, a plaintext remote
// endpoint is not.
func ValidateEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("mcpclient: an endpoint is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("mcpclient: the endpoint is not a valid URL")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", errors.New("mcpclient: the endpoint must use https")
	}
	if parsed.Host == "" {
		return "", errors.New("mcpclient: the endpoint must include a host")
	}
	if parsed.User != nil {
		return "", errors.New("mcpclient: the endpoint must not carry user information")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("mcpclient: the endpoint must not carry a query or fragment")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return "", errors.New("mcpclient: a remote endpoint must use https")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	if parsed.Path == "" {
		parsed.Path = "/mcp"
	}
	return parsed.String(), nil
}

// isLoopbackHost reports whether a host names this machine.
func isLoopbackHost(host string) bool {
	lowered := strings.ToLower(host)
	return lowered == "localhost" || lowered == "127.0.0.1" || lowered == "::1"
}

// normalizeIssuer validates an issuer value. The token endpoint compares it exactly, so it is
// stored as given (trimmed) rather than case-folded.
func normalizeIssuer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 255 {
		return "", errors.New("mcpclient: the issuer is not valid")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("mcpclient: the issuer must not contain whitespace")
	}
	return trimmed, nil
}

// normalizeCredentialRef validates the public credential reference.
//
// A reference names a credential, not a credential. The secret prefixes are refused explicitly so
// a caller that pastes the value shown once at creation is stopped before it reaches a file.
func normalizeCredentialRef(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 128 {
		return "", errors.New("mcpclient: the credential reference is too long")
	}
	for _, prefix := range []string{"fms_", "fmcs_", "fmo_"} {
		if strings.HasPrefix(trimmed, prefix) {
			return "", errors.New("mcpclient: the credential reference is a secret value; pass the client id or a label instead")
		}
	}
	for _, char := range trimmed {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '_', char == '-', char == '.', char == ':':
		default:
			return "", errors.New("mcpclient: the credential reference contains an unsupported character")
		}
	}
	return trimmed, nil
}

// validateContractVersion accepts the MCP contract revision shape (`2026-07-28`).
func validateContractVersion(raw string) error {
	if raw == "" {
		return errors.New("mcpclient: a contract version is required")
	}
	if len(raw) != len("2006-01-02") {
		return errors.New("mcpclient: the contract version must be a YYYY-MM-DD revision")
	}
	for index, char := range raw {
		if index == 4 || index == 7 {
			if char != '-' {
				return errors.New("mcpclient: the contract version must be a YYYY-MM-DD revision")
			}
			continue
		}
		if char < '0' || char > '9' {
			return errors.New("mcpclient: the contract version must be a YYYY-MM-DD revision")
		}
	}
	return nil
}

// Generate renders one profile entry. The result is deterministic: the same target always
// produces the same bytes, which is what lets a freshness check compare digests.
func Generate(target Target) (Artifact, error) {
	if err := ValidateAlias(target.Alias); err != nil {
		return Artifact{}, err
	}
	profile, err := LookupProfile(target.Profile)
	if err != nil {
		return Artifact{}, err
	}
	endpoint, err := ValidateEndpoint(target.Endpoint)
	if err != nil {
		return Artifact{}, err
	}
	if err := validateContractVersion(target.ContractVersion); err != nil {
		return Artifact{}, err
	}
	scopes, err := NormalizeScopes(target.Scopes)
	if err != nil {
		return Artifact{}, err
	}
	credentialRef, err := normalizeCredentialRef(target.CredentialRef)
	if err != nil {
		return Artifact{}, err
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil {
		return Artifact{}, errors.New("mcpclient: the endpoint is not a valid URL")
	}
	issuer := target.Issuer
	if strings.TrimSpace(issuer) == "" {
		issuer = parsedEndpoint.Scheme + "://" + parsedEndpoint.Host
	}
	issuer, err = normalizeIssuer(issuer)
	if err != nil {
		return Artifact{}, err
	}
	switch target.Auth {
	case AuthStaticToken:
	case AuthOAuthClient:
		if credentialRef == "" {
			return Artifact{}, errors.New("mcpclient: an OAuth client entry needs a client id reference")
		}
	default:
		return Artifact{}, errors.New("mcpclient: the authentication kind is not supported")
	}

	secretRef := "keystore://fleetops/" + target.Alias + "/" + string(target.Auth)
	entry := map[string]any{
		"url":       endpoint,
		"transport": TransportStreamableHTTP,
		"fleetops": map[string]any{
			"alias":            target.Alias,
			"auth":             string(target.Auth),
			"contract_version": target.ContractVersion,
			"credential_ref":   credentialRef,
			"scopes":           scopes,
			"secret_ref":       secretRef,
		},
	}
	tokenEnv := profile.TokenEnvVar
	switch target.Auth {
	case AuthStaticToken:
		entry["headers"] = map[string]any{
			"Authorization": "Bearer ${" + profile.TokenEnvVar + "}",
		}
	case AuthOAuthClient:
		tokenURL := parsedEndpoint.Scheme + "://" + parsedEndpoint.Host + "/api/v1/oauth/token"
		entry["auth"] = map[string]any{
			"type":          "oauth2_client_credentials",
			"token_url":     tokenURL,
			"issuer":        issuer,
			"client_id":     credentialRef,
			"client_secret": "${" + profile.SecretEnvVar + "}",
		}
		tokenEnv = profile.SecretEnvVar
	}

	var snippet string
	switch profile.Format {
	case FormatJSON:
		snippet, err = renderJSONSnippet(profile, target.Alias, entry)
	case FormatTOML:
		snippet, err = renderTOMLSnippet(profile, target.Alias, target.Auth, issuer, credentialRef, scopes, target.ContractVersion, secretRef, endpoint)
	default:
		return Artifact{}, fmt.Errorf("mcpclient: the profile format %q is not supported", string(profile.Format))
	}
	if err != nil {
		return Artifact{}, err
	}
	path := strings.TrimSpace(target.ConfigPath)

	artifact := Artifact{
		Alias:       target.Alias,
		Profile:     profile.ID,
		DisplayName: profile.DisplayName,
		Format:      profile.Format,
		Path:        path,
		Table:       profile.entryTableName(target.Alias),
		Snippet:     snippet,
		Entry:       entry,
		Version:     target.ContractVersion,
		Auth:        target.Auth,
		SecretRef:   secretRef,
		TokenEnv:    tokenEnv,
	}
	artifact.Warnings = profile.Notes
	if secretMaterial := FindSecretMaterial(snippet); secretMaterial != "" {
		return Artifact{}, errors.New("mcpclient: the generated entry contains secret material")
	}
	return artifact, nil
}

// renderJSONSnippet renders the container plus the entry, because a JSON fragment cannot be pasted
// on its own: the operator needs the enclosing object too.
func renderJSONSnippet(profile Profile, alias string, entry map[string]any) (string, error) {
	document := map[string]any{
		profile.EntryContainer: map[string]any{
			alias: entry,
		},
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return "", errors.New("mcpclient: the entry could not be encoded")
	}
	return string(encoded) + "\n", nil
}

// renderTOMLSnippet renders the owned table and its sub-tables.
//
// The values are quoted with Go's strconv.Quote, which is a valid TOML basic string for the
// URL/identifier values this package writes; no value is free-form operator text.
func renderTOMLSnippet(profile Profile, alias string, auth AuthKind,
	issuer, credentialRef string, scopes []string, version, secretRef, endpoint string) (string, error) {
	table := profile.EntryContainer + "." + alias
	var builder strings.Builder
	builder.WriteString("# Managed by FleetOps. Only this table is rewritten; other MCP servers are preserved.\n")
	builder.WriteString("[" + table + "]\n")
	builder.WriteString("url = " + strconv.Quote(endpoint) + "\n")
	builder.WriteString("transport = " + strconv.Quote(TransportStreamableHTTP) + "\n")
	builder.WriteString("\n[" + table + ".fleetops]\n")
	builder.WriteString("alias = " + strconv.Quote(alias) + "\n")
	builder.WriteString("auth = " + strconv.Quote(string(auth)) + "\n")
	builder.WriteString("contract_version = " + strconv.Quote(version) + "\n")
	if credentialRef != "" {
		builder.WriteString("credential_ref = " + strconv.Quote(credentialRef) + "\n")
	}
	builder.WriteString("secret_ref = " + strconv.Quote(secretRef) + "\n")
	builder.WriteString("scopes = [" + quoteJoin(scopes) + "]\n")
	switch auth {
	case AuthStaticToken:
		builder.WriteString("\n[" + table + ".headers]\n")
		builder.WriteString("Authorization = " + strconv.Quote("Bearer ${"+profile.TokenEnvVar+"}") + "\n")
	case AuthOAuthClient:
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return "", errors.New("mcpclient: the endpoint is not a valid URL")
		}
		builder.WriteString("\n[" + table + ".auth]\n")
		builder.WriteString("type = \"oauth2_client_credentials\"\n")
		builder.WriteString("token_url = " + strconv.Quote(parsed.Scheme+"://"+parsed.Host+"/api/v1/oauth/token") + "\n")
		builder.WriteString("issuer = " + strconv.Quote(issuer) + "\n")
		builder.WriteString("client_id = " + strconv.Quote(credentialRef) + "\n")
		builder.WriteString("client_secret = " + strconv.Quote("${"+profile.SecretEnvVar+"}") + "\n")
	}
	return builder.String(), nil
}

// quoteJoin renders a string slice as a TOML array body.
func quoteJoin(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, strconv.Quote(value))
	}
	return strings.Join(quoted, ", ")
}

// Fingerprint returns a short deterministic digest of one entry. It is an integrity marker, not
// a credential: it is stored in the local state file and in the server-side record.
func Fingerprint(entry map[string]any) string {
	encoded, err := json.Marshal(entry)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:16])
}

// secretPrefixes are the type markers Issue #37 issues. They are not secrets themselves, but a
// value that carries one is.
var secretPrefixes = []string{"fms_", "fmcs_", "fmo_"}

// FindSecretMaterial returns the first secret-looking value in text, or "".
//
// It is the package's own guard: generation, merging and the Web/CLI adapters assert it before a
// payload leaves the process. It is deliberately conservative — a false positive only refuses a
// template, a false negative would put a credential in an ordinary file.
func FindSecretMaterial(text string) string {
	for _, prefix := range secretPrefixes {
		if index := strings.Index(text, prefix); index >= 0 {
			end := index
			for end < len(text) && isCredentialChar(text[end]) {
				end++
			}
			if end-index >= len(prefix)+8 {
				return text[index:end]
			}
		}
	}
	// A bare bearer value after the scheme is the other shape a leak takes.
	for offset := 0; ; {
		index := strings.Index(text[offset:], "Bearer ")
		if index < 0 {
			break
		}
		start := offset + index + len("Bearer ")
		end := start
		for end < len(text) && isCredentialChar(text[end]) {
			end++
		}
		value := text[start:end]
		if len(value) >= 20 && !strings.HasPrefix(value, "${") {
			return value
		}
		offset = end
		if offset >= len(text) {
			break
		}
	}
	return ""
}

// isCredentialChar reports whether a byte can appear in an opaque credential value.
func isCredentialChar(char byte) bool {
	switch {
	case char >= 'a' && char <= 'z':
	case char >= 'A' && char <= 'Z':
	case char >= '0' && char <= '9':
	case char == '-', char == '_', char == '.', char == '~', char == '+', char == '/', char == '=':
	default:
		return false
	}
	return true
}
