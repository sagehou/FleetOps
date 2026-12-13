package telemetry

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

func packageEventReport(t *testing.T, payload map[string]any, occurredAt time.Time) domain.EventReport {
	t.Helper()
	node := domain.NodeID("22222222-2222-4222-8222-222222222222")
	return domain.EventReport{
		BatchID: "batch-package",
		NodeID:  node,
		AgentID: "33333333-3333-4333-8333-333333333333",
		Events: []domain.Event{{
			ID:         "event-package",
			Type:       contract.EventTypePackageUpdatesDetected,
			Severity:   contract.SeverityInfo,
			OccurredAt: occurredAt,
			NodeID:     &node,
			Source:     corepackages.EventSource,
			Payload:    payload,
		}},
	}
}

func validPackagePayload(t *testing.T, collectedAt time.Time) map[string]any {
	t.Helper()
	raw, err := corepackages.MarshalPayload(corepackages.Payload{
		Version:      corepackages.PayloadVersion,
		Manager:      "apt",
		Distribution: corepackages.Distribution{ID: "ubuntu", Version: "24.04"},
		Supported:    true,
		State:        "available",
		Detail:       "collected",
		CollectedAt:  collectedAt,
		Updates: []corepackages.Update{{
			Name: "libssl3", Architecture: "amd64", CurrentVersion: "3.0.2-1",
			CandidateVersion: "3.0.2-2", Repository: "Ubuntu:24.04/noble-security",
			Security: true, SecuritySource: "repository", Kind: "library",
		}},
		Disk:              corepackages.Disk{Known: true, Path: "/", FreeBytes: 10, TotalBytes: 20},
		MetadataCacheOnly: true,
	})
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	return raw
}

func TestValidateEventReportAcceptsAPackageSnapshot(t *testing.T) {
	t.Parallel()

	collectedAt := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	report := packageEventReport(t, validPackagePayload(t, collectedAt), collectedAt)
	if err := validateEventReport(report, 10, collectedAt.Add(time.Minute)); err != nil {
		t.Fatalf("validateEventReport: %v", err)
	}
}

func TestValidateEventReportRefusesAnInvalidPackageSnapshot(t *testing.T) {
	t.Parallel()

	collectedAt := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		report domain.EventReport
	}{
		{
			name: "unknown version",
			report: packageEventReport(t, func() map[string]any {
				payload := validPackagePayload(t, collectedAt)
				payload["version"] = "2"
				return payload
			}(), collectedAt),
		},
		{
			name: "future collection",
			report: packageEventReport(t, func() map[string]any {
				return validPackagePayload(t, collectedAt.Add(time.Hour))
			}(), collectedAt.Add(time.Hour)),
		},
		{
			name: "occurred mismatch",
			report: packageEventReport(t, validPackagePayload(t, collectedAt),
				collectedAt.Add(time.Hour)),
		},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if err := validateEventReport(testCase.report, 10, collectedAt.Add(time.Minute)); err == nil {
				t.Fatal("an invalid package event was accepted")
			}
		})
	}
}
