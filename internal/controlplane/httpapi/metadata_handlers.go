package httpapi

import (
	"net/http"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

const currentAPIVersion = "v1"

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, generated.VersionNegotiation{
		Current:           currentAPIVersion,
		MinimumSupported:  currentAPIVersion,
		DeprecationPolicy: "additive-within-version",
		AdditiveGuarantees: []string{
			"new_optional_fields", "new_response_headers", "new_enum_values_with_unknown_tolerance",
			"new_operations", "new_error_codes",
		},
		BreakingChangeRules: []string{
			"requires_new_path_version", "requires_client_migration_guide",
			"requires_dual_serving_window", "never_renames_stable_error_codes",
		},
	})
}

// Use the same condition for discovery and the signed batch route.
func (s *Server) metricsEnabled() bool {
	return s.cfg.Agents != nil && s.cfg.AgentAuth != nil && s.cfg.Telemetry != nil &&
		s.cfg.Heartbeat != nil && s.cfg.AgentConfig != nil
}

// Advertise installed services only. A feature hint carries no user permissions.
func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request) {
	locales := domain.DefaultInstanceLocaleConfig()
	locale := generated.InstanceLocaleConfig{
		DefaultLocale:  locales.DefaultLocale,
		FallbackLocale: locales.FallbackLocale,
	}
	for _, entry := range locales.SupportedLocales {
		locale.SupportedLocales = append(locale.SupportedLocales, generated.SupportedLocale{
			Tag:        entry.Tag,
			IsDefault:  entry.IsDefault,
			NativeName: pointer(entry.NativeName),
		})
	}
	flags := domain.FeatureFlags{
		AgentEnrollment: s.cfg.Agents != nil,
		MetricsIngest:   s.metricsEnabled(),
		TaskEngine:      s.cfg.Tasks != nil,
		Approvals:       s.cfg.Plans != nil,
		ResourceGraph:   s.cfg.Services.ResourceGraph != nil,
		EvidenceExport:  s.cfg.Services.Exports != nil,
		MCP:             s.cfg.MCP != nil,
	}
	writeJSON(w, http.StatusOK, generated.CapabilitiesResponse{
		APIVersion:           currentAPIVersion,
		SupportedAPIVersions: []string{currentAPIVersion},
		ServerTime:           time.Now().UTC(),
		ProtocolRevisions: generated.ProtocolRevisions{
			MCPPrimary:    string(generated.MCPProtocolRevisionX2026X07X28),
			MCPCompatible: []string{string(generated.MCPProtocolRevisionX2025X11X25)},
			MCPTransports: []string{string(generated.MCPTransportStreamableHTTP)},
		},
		Locale: locale,
		Features: generated.FeatureFlags{
			AgentEnrollment: &flags.AgentEnrollment,
			MetricsIngest:   &flags.MetricsIngest,
			TaskEngine:      &flags.TaskEngine,
			Approvals:       &flags.Approvals,
			ResourceGraph:   &flags.ResourceGraph,
			EvidenceExport:  &flags.EvidenceExport,
			MCP:             &flags.MCP,
		},
	})
}
