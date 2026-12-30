package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestRouteContractDiscovery(t *testing.T) {
	auth := &contractAuth{}
	full := contractServer(t, &contractMux{ServeMux: http.NewServeMux()}, auth).cfg
	full.Services.ResourceGraph = struct{ app.ResourceGraphService }{}
	full.Services.Exports = struct{ app.ExportJobService }{}
	partial := full
	partial.AgentAuth = nil
	partial.MCP = nil
	partial.Services.Exports = nil
	for _, tc := range []struct {
		name string
		cfg  Config
		want domain.FeatureFlags
	}{
		{"minimal", Config{}, domain.FeatureFlags{}},
		{"partial", partial, domain.FeatureFlags{
			AgentEnrollment: true, TaskEngine: true, Approvals: true, ResourceGraph: true,
		}},
		{"full", full, domain.FeatureFlags{
			AgentEnrollment: true, MetricsIngest: true, TaskEngine: true, Approvals: true,
			ResourceGraph: true, EvidenceExport: true, MCP: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, err := New(auth, contractSetup{}, contractOIDC{}, tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"/api/v1/version", "/api/v1/capabilities"} {
				for _, credentials := range []bool{false, true} {
					req := httptest.NewRequest(http.MethodGet, path, nil)
					req.Header.Set("X-Request-Id", "meta-test")
					if credentials {
						req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "private-marker"})
						req.Header.Set("Authorization", "Bearer private-marker")
					}
					w := httptest.NewRecorder()
					start := time.Now().UTC()
					server.ServeHTTP(w, req)
					if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" ||
						w.Header().Get("X-Request-Id") != "meta-test" || w.Header().Get("Cache-Control") != "no-store" ||
						w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "private-marker") {
						t.Fatalf("unsafe public response for %s: status %d", path, w.Code)
					}
					decoder := json.NewDecoder(w.Body)
					decoder.DisallowUnknownFields()
					if path == "/api/v1/version" {
						var v generated.VersionNegotiation
						if err := decoder.Decode(&v); err != nil || v.Current != "v1" || v.MinimumSupported != "v1" ||
							v.DeprecationPolicy != "additive-within-version" || !slices.Contains(v.BreakingChangeRules, "requires_new_path_version") ||
							!slices.Contains(v.AdditiveGuarantees, "new_optional_fields") {
							t.Fatalf("invalid version policy: %v", err)
						}
					} else {
						checkDiscoveryCapabilities(t, decoder, start, tc.want)
					}
				}
				w := httptest.NewRecorder()
				server.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
				if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
					t.Fatalf("POST %s returned %d", path, w.Code)
				}
			}
			if auth.sessions != 0 || auth.signatures != 0 || auth.bearers != 0 {
				t.Fatal("public metadata consumed credentials")
			}
		})
	}
}

func checkDiscoveryCapabilities(t *testing.T, decoder *json.Decoder, start time.Time, want domain.FeatureFlags) {
	t.Helper()
	var c generated.CapabilitiesResponse
	if err := decoder.Decode(&c); err != nil {
		t.Fatal(err)
	}
	if c.APIVersion != "v1" || !slices.Equal(c.SupportedAPIVersions, []string{"v1"}) ||
		c.ServerTime.Location() != time.UTC || c.ServerTime.Before(start) || c.ServerTime.After(time.Now()) {
		t.Fatal("unexpected API version or server time")
	}
	p := c.ProtocolRevisions
	if p.MCPPrimary != "2026-07-28" || !slices.Equal(p.MCPCompatible, []string{"2025-11-25"}) ||
		!slices.Equal(p.MCPTransports, []string{"streamable_http"}) {
		t.Fatalf("unexpected MCP discovery: %+v", p)
	}
	tags := map[string]bool{}
	for _, locale := range c.Locale.SupportedLocales {
		if _, duplicate := tags[locale.Tag]; duplicate || locale.IsDefault != (locale.Tag == "en-US") {
			t.Fatal("duplicate locale or incorrect default")
		}
		tags[locale.Tag] = true
	}
	if c.Locale.DefaultLocale != "en-US" || c.Locale.FallbackLocale != "en-US" || !tags["zh-CN"] || !tags["en-US"] {
		t.Fatal("missing initial locales or fallback")
	}
	f := c.Features
	if f.AgentEnrollment == nil || f.MetricsIngest == nil || f.TaskEngine == nil || f.Approvals == nil ||
		f.ResourceGraph == nil || f.EvidenceExport == nil || f.MCP == nil {
		t.Fatal("omitted feature flag can cause clients to assume a schema default")
	}
	got := domain.FeatureFlags{
		AgentEnrollment: *f.AgentEnrollment, MetricsIngest: *f.MetricsIngest, TaskEngine: *f.TaskEngine,
		Approvals: *f.Approvals, ResourceGraph: *f.ResourceGraph, EvidenceExport: *f.EvidenceExport, MCP: *f.MCP,
	}
	if got != want {
		t.Fatalf("advertised %+v, want %+v", got, want)
	}
}
