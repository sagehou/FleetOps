package domain

import "github.com/sagehou/fleetops/internal/domain/contract"

// HealthState is the health of the instance or one internal dependency.
type HealthState = contract.HealthState

// ComponentHealth describes one internal dependency without exposing paths or secrets.
type ComponentHealth struct {
	State         HealthState
	LastErrorCode string
	CheckedAt     *Timestamp
}

// HealthReport is the instance health report served by the probes.
//
// Liveness deliberately describes the process only: an optional dependency outage must never
// cause an orchestrator to restart a healthy process, which would turn a partial failure into
// an outage.
type HealthReport struct {
	State      HealthState
	CheckedAt  Timestamp
	Version    string
	APIVersion string
	Database   *ComponentHealth
	TaskEngine *ComponentHealth
	AuditChain *ComponentHealth
	MCP        *ComponentHealth
}

// SupportedLocale is one locale the instance can render.
type SupportedLocale struct {
	Tag        string
	IsDefault  bool
	NativeName string
}

// InstanceLocaleConfig advertises locale capability so a client can negotiate before login.
type InstanceLocaleConfig struct {
	SupportedLocales []SupportedLocale
	DefaultLocale    string
	FallbackLocale   string
}

// ProtocolRevisions pins the supported MCP revisions.
//
// HTTP+SSE is absent by design: the deprecated transport must not reappear through a
// feature flag.
type ProtocolRevisions struct {
	MCPPrimary    string
	MCPCompatible []string
	MCPTransports []string
}

// FeatureFlags advertises adapter-visible capability. Flags are hints; every call is still
// authorized server-side.
type FeatureFlags struct {
	AgentEnrollment bool
	MetricsIngest   bool
	TaskEngine      bool
	Approvals       bool
	ResourceGraph   bool
	EvidenceExport  bool
	MCP             bool
}

// Capabilities is the version-negotiation response for adapters.
type Capabilities struct {
	APIVersion             string
	SupportedAPIVersions   []string
	ServerTime             Timestamp
	ProtocolRevisions      ProtocolRevisions
	Locale                 InstanceLocaleConfig
	Features               FeatureFlags
}

// DefaultInstanceLocaleConfig returns the initial-release locale capability.
func DefaultInstanceLocaleConfig() InstanceLocaleConfig {
	return InstanceLocaleConfig{
		SupportedLocales: []SupportedLocale{
			{Tag: "zh-CN", NativeName: "简体中文"},
			{Tag: "en-US", IsDefault: true, NativeName: "English (United States)"},
		},
		DefaultLocale:  FallbackLocale,
		FallbackLocale: FallbackLocale,
	}
}
