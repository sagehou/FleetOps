package mcpclient

import (
	"fmt"
	"sort"
	"strings"
)

// Freshness is the update state of one installed client configuration.
type Freshness string

// The declared freshness values. They are stable wire values: Web renders them and CLI prints them.
const (
	// FreshnessCurrent means the installation matches the current contract.
	FreshnessCurrent Freshness = "current"
	// FreshnessStaleVersion means the MCP contract revision changed.
	FreshnessStaleVersion Freshness = "stale_version"
	// FreshnessStaleScopes means the required permission set changed.
	FreshnessStaleScopes Freshness = "stale_scopes"
	// FreshnessStaleEndpoint means the deployment endpoint changed.
	FreshnessStaleEndpoint Freshness = "stale_endpoint"
	// FreshnessUnknown means the installation has no recorded contract revision, for example
	// after a rollback to an untracked backup.
	FreshnessUnknown Freshness = "unknown"
)

// Descriptor is the current contract an installation is compared against.
type Descriptor struct {
	// Endpoint is the current MCP endpoint.
	Endpoint string
	// Issuer is the current credential issuer.
	Issuer string
	// ContractVersion is the current MCP contract revision.
	ContractVersion string
	// Scopes is the permission set the current client needs.
	Scopes []string
}

// Status is the comparison result for one installation.
type Status struct {
	// Alias and Profile identify the installation.
	Alias   string
	Profile string
	// Path is the configuration file the installation manages.
	Path string
	// Freshness is the primary reason the installation is stale, or current.
	Freshness Freshness
	// InstalledVersion and CurrentVersion are the compared contract revisions.
	InstalledVersion string
	CurrentVersion   string
	// MissingScopes are permissions the current contract requires and the installation lacks.
	MissingScopes []string
	// ExtraScopes are permissions the installation requests that the current contract no longer
	// lists. They are reported, not removed implicitly: narrowing a client's access is the
	// operator's decision.
	ExtraScopes []string
	// EndpointChanged reports a different deployment endpoint.
	EndpointChanged bool
	// NeedsUpdate is true for every non-current result.
	NeedsUpdate bool
}

// Compare reports whether an installation is stale and why.
func Compare(instance Instance, current Descriptor) Status {
	status := Status{
		Alias:            instance.Alias,
		Profile:          instance.Profile,
		Path:             instance.Path,
		InstalledVersion: instance.ContractVersion,
		CurrentVersion:   current.ContractVersion,
	}
	if currentEndpoint, err := ValidateEndpoint(current.Endpoint); err == nil && currentEndpoint != "" {
		status.EndpointChanged = currentEndpoint != instance.Endpoint
	}
	installedScopes := scopeSet(instance.Scopes)
	currentScopes := scopeSet(current.Scopes)
	for scope := range currentScopes {
		if _, present := installedScopes[scope]; !present {
			status.MissingScopes = append(status.MissingScopes, scope)
		}
	}
	for scope := range installedScopes {
		if _, present := currentScopes[scope]; !present {
			status.ExtraScopes = append(status.ExtraScopes, scope)
		}
	}
	sort.Strings(status.MissingScopes)
	sort.Strings(status.ExtraScopes)

	switch {
	case strings.TrimSpace(instance.ContractVersion) == "" || instance.RolledBackAt != nil:
		status.Freshness = FreshnessUnknown
	case status.EndpointChanged:
		status.Freshness = FreshnessStaleEndpoint
	case instance.ContractVersion != current.ContractVersion:
		status.Freshness = FreshnessStaleVersion
	case len(status.MissingScopes) > 0 || len(status.ExtraScopes) > 0:
		status.Freshness = FreshnessStaleScopes
	default:
		status.Freshness = FreshnessCurrent
	}
	status.NeedsUpdate = status.Freshness != FreshnessCurrent
	return status
}

// Summary returns one operator-facing sentence. It contains no credential and no free-form text
// from a client configuration.
func (s Status) Summary() string {
	switch s.Freshness {
	case FreshnessCurrent:
		return fmt.Sprintf("%s is up to date", s.Alias)
	case FreshnessStaleVersion:
		return fmt.Sprintf("%s was generated for %s and the current contract is %s",
			s.Alias, s.InstalledVersion, s.CurrentVersion)
	case FreshnessStaleEndpoint:
		return fmt.Sprintf("%s points at a different endpoint", s.Alias)
	case FreshnessStaleScopes:
		return fmt.Sprintf("%s needs a different permission set (%d missing, %d extra)",
			s.Alias, len(s.MissingScopes), len(s.ExtraScopes))
	default:
		return fmt.Sprintf("%s has no recorded contract revision", s.Alias)
	}
}

// scopeSet indexes a scope list.
func scopeSet(scopes []string) map[string]struct{} {
	set := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		set[strings.TrimSpace(scope)] = struct{}{}
	}
	delete(set, "")
	return set
}
