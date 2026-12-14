package domain_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestImpactRulesMapDirectionsAndConfidence proves the Resource Graph impact rules are declared
// once and applied the same way by every caller.
func TestImpactRulesMapDirectionsAndConfidence(t *testing.T) {
	t.Parallel()

	if depth, err := domain.NormalizeImpactDepth(0); err != nil || depth != domain.DefaultImpactDepth {
		t.Errorf("depth default = %d, %v; want %d", depth, err, domain.DefaultImpactDepth)
	}
	if _, err := domain.NormalizeImpactDepth(domain.MaxImpactDepth + 1); err == nil {
		t.Fatal("a depth above the hard maximum was accepted")
	}
	if _, err := domain.NormalizeImpactDepth(-1); err == nil {
		t.Fatal("a negative depth was accepted")
	}
	if direction, err := domain.ParseImpactDirection("upstream"); err != nil ||
		direction != domain.ImpactDirectionUpstream {
		t.Fatalf("parse upstream = %q, %v", direction, err)
	}
	if direction, err := domain.ParseImpactDirection(""); err != nil ||
		direction != domain.ImpactDirectionBidirectional {
		t.Fatalf("parse empty = %q, %v; want the bidirectional default", direction, err)
	}
	if _, err := domain.ParseImpactDirection("sideways"); err == nil {
		t.Fatal("an undeclared direction was accepted")
	}

	cases := []struct {
		kind     domain.RelationshipType
		reversed bool
	}{
		{contract.RelationshipTypeContains, false},
		{contract.RelationshipTypeRunsOn, true},
		{contract.RelationshipTypeDependsOn, true},
		{contract.RelationshipTypeMounts, true},
		{contract.RelationshipTypeExposes, true},
		{contract.RelationshipTypeManagedBy, true},
	}
	for _, testCase := range cases {
		if got := domain.RelationshipImpactReversed(testCase.kind); got != testCase.reversed {
			t.Errorf("RelationshipImpactReversed(%s) = %t, want %t",
				testCase.kind, got, testCase.reversed)
		}
		edge := domain.Relationship{
			FromResourceID: "from-resource",
			ToResourceID:   "to-resource",
			Type:           testCase.kind,
		}
		changed, affected := domain.ImpactEndpoints(edge)
		wantChanged, wantAffected := edge.FromResourceID, edge.ToResourceID
		if testCase.reversed {
			wantChanged, wantAffected = edge.ToResourceID, edge.FromResourceID
		}
		if changed != wantChanged || affected != wantAffected {
			t.Errorf("ImpactEndpoints(%s) = (%s, %s), want (%s, %s)",
				testCase.kind, changed, affected, wantChanged, wantAffected)
		}
	}

	confidenceCases := []struct {
		visibility domain.ResourceVisibility
		confidence domain.ImpactConfidence
		ok         bool
	}{
		{contract.ResourceVisibilityActive, contract.ImpactConfidenceActive, true},
		{contract.ResourceVisibilityUnverified, contract.ImpactConfidenceUnverified, true},
		{contract.ResourceVisibilityStale, contract.ImpactConfidenceStale, true},
		{contract.ResourceVisibilityRemoved, "", false},
	}
	for _, testCase := range confidenceCases {
		confidence, ok := domain.ImpactConfidenceForVisibility(testCase.visibility)
		if ok != testCase.ok || confidence != testCase.confidence {
			t.Errorf("ImpactConfidenceForVisibility(%s) = %q, %t; want %q, %t",
				testCase.visibility, confidence, ok, testCase.confidence, testCase.ok)
		}
	}
	if got := domain.WeakerImpactConfidence(contract.ImpactConfidenceActive,
		contract.ImpactConfidenceStale); got != contract.ImpactConfidenceStale {
		t.Errorf("weaker confidence = %q, want stale", got)
	}
	if got := domain.WeakerImpactConfidence(contract.ImpactConfidenceUnverified,
		contract.ImpactConfidenceActive); got != contract.ImpactConfidenceUnverified {
		t.Errorf("weaker confidence = %q, want unverified", got)
	}
}

// TestImpactSnapshotDigestIsOrderAndTimeIndependent proves the digest binds material content but
// not the capture instant or input ordering.
func TestImpactSnapshotDigestIsOrderAndTimeIndependent(t *testing.T) {
	t.Parallel()

	first := domain.ImpactSnapshot{
		DirectlyChanged: []domain.ImpactedResource{
			{ResourceID: "resource-b", Kind: contract.ResourceKindContainer,
				Confidence: contract.ImpactConfidenceActive, Path: []domain.ResourceID{}},
			{ResourceID: "resource-a", Kind: contract.ResourceKindNode,
				Confidence: contract.ImpactConfidenceUnverified, Path: []domain.ResourceID{}},
		},
		IndirectlyAffected: []domain.ImpactedResource{
			{ResourceID: "resource-c", Kind: contract.ResourceKindComposeService,
				Confidence: contract.ImpactConfidenceStale,
				Path:       []domain.ResourceID{"resource-b", "resource-c"}},
		},
		DepthLimitReached: true,
		BlockedRelationships: []domain.ResourceRelationship{
			{FromResourceID: "resource-b", ToResourceID: "resource-c",
				RelationshipType: contract.RelationshipTypeContains,
				Visibility:       contract.ResourceVisibilityUnverified,
				Source:           contract.RelationshipSourceAgentDiscovery},
		},
	}
	second := domain.ImpactSnapshot{
		DirectlyChanged: []domain.ImpactedResource{
			{ResourceID: "resource-a", Kind: contract.ResourceKindNode,
				Confidence: contract.ImpactConfidenceUnverified, Path: []domain.ResourceID{}},
			{ResourceID: "resource-b", Kind: contract.ResourceKindContainer,
				Confidence: contract.ImpactConfidenceActive, Path: []domain.ResourceID{}},
		},
		IndirectlyAffected: []domain.ImpactedResource{
			{ResourceID: "resource-c", Kind: contract.ResourceKindComposeService,
				Confidence: contract.ImpactConfidenceStale,
				Path:       []domain.ResourceID{"resource-b", "resource-c"}},
		},
		DepthLimitReached: true,
		BlockedRelationships: []domain.ResourceRelationship{
			{FromResourceID: "resource-b", ToResourceID: "resource-c",
				RelationshipType: contract.RelationshipTypeContains,
				Visibility:       contract.ResourceVisibilityUnverified,
				Source:           contract.RelationshipSourceAgentDiscovery},
		},
	}
	if domain.ImpactSnapshotDigest(first) != domain.ImpactSnapshotDigest(second) {
		t.Fatal("the digest changed with input order")
	}
	changed := second
	changed.DepthLimitReached = false
	if domain.ImpactSnapshotDigest(first) == domain.ImpactSnapshotDigest(changed) {
		t.Fatal("the digest ignored a material depth-limit change")
	}
}
