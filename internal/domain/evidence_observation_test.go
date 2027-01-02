package domain

import (
	"testing"
	"time"
)

func TestObservationEvidenceReferenceValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	valid := ObservationEvidenceReference{
		ObservationID: "obs-1", NodeID: "node-1", Attempt: 1,
		Validator: ObservationValidatorSystemdUnit, Status: ObservationResultObserved,
		ObservedAt: now, CompletedAt: now.Add(time.Second),
		Findings: []ObservationFinding{{
			TargetResourceID: "unit-1", Kind: "systemd_unit", Found: true,
			State: map[string]string{"active_state": "active"}, ObservedAt: now,
		}},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid reference: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*ObservationEvidenceReference)
	}{
		{"missing node", func(r *ObservationEvidenceReference) { r.NodeID = "" }},
		{"missing attempt", func(r *ObservationEvidenceReference) { r.Attempt = 0 }},
		{"missing completion", func(r *ObservationEvidenceReference) { r.CompletedAt = time.Time{} }},
		{"invalid error code", func(r *ObservationEvidenceReference) {
			r.Status = ObservationResultUnavailable
			r.Findings = nil
			r.ErrorCode = "Bad:Code"
		}},
		{"finding after result", func(r *ObservationEvidenceReference) {
			r.Findings[0].ObservedAt = now.Add(time.Minute)
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			candidate.Findings = append([]ObservationFinding(nil), valid.Findings...)
			test.mutate(&candidate)
			if err := candidate.Validate(); err == nil {
				t.Fatalf("invalid reference accepted: %+v", candidate)
			}
		})
	}
}
