package domain

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// MFA step-up and the Owner emergency override (Issue #43).
//
// This file is additive to the Issue #3 domain model. It states two policies that the plan and
// approval rows already carry the data for, so no contract shape is widened:
//
//   - which plans need a fresh step-up at execution. The approval decision records the MFA
//     presentation (method + satisfied instant, bound to the plan fingerprint). A deploy/admin
//     plan is executable only while that evidence is inside `StepUpWindow`; after the window the
//     decision must be re-verified (the same approval endpoint records a new step-up) instead of
//     silently executing on an old factor.
//   - how an Owner emergency override names the blocked relationships. The frozen
//     `EmergencyOverride.cleared_relationship_ids` contract requires UUIDs, while the Resource
//     Graph identity is the typed edge tuple (from, type, to). #40 owns that identity, so this
//     file does not invent a second edge table: it derives a name-based UUID from the tuple.
//     The same edge always yields the same id, and a different edge cannot collide in practice.

// IsKnownStepUpMethod reports whether the value is a declared step-up method.
//
// The plan service and the reconciliation service share one vocabulary; the exported wrapper keeps
// the keyword check in one place.
func IsKnownStepUpMethod(method StepUpMethod) bool {
	return isKnownStepUpMethod(method)
}

// RequiresExecutionStepUp reports whether a plan's risk level needs a fresh MFA step-up before
// execution.
//
// The deploy class floors at high and the admin class floors at critical, so "high or critical"
// is exactly the deploy/admin set. Medium (the operate class) still needs fresh MFA for the
// approval decision; it does not require a second presentation to start the work.
func RequiresExecutionStepUp(risk RiskLevel) bool {
	return risk == contract.RiskLevelHigh || risk == contract.RiskLevelCritical
}

// IsKnownReconciliationRole reports whether the preset role may resolve an unknown outcome for a
// task at this risk.
//
// The Issue's boundary is explicit: Admin handles Low/Medium/High, Owner handles everything
// including Critical. A custom role or an Agent principal is refused here and documented as a
// fail-closed limit, because "can operate tasks" is not the same authority as "may declare what
// actually happened on a host".
func IsKnownReconciliationRole(role Role, risk RiskLevel) bool {
	switch role {
	case RoleOwner:
		return true
	case RoleAdmin:
		return risk != contract.RiskLevelCritical
	default:
		return false
	}
}

// Emergency override bounds. The contract's EmergencyOverride schema fixes the reason length
// (8..1024) and the cleared list size (1..500).
const (
	MinOverrideReasonLength = 8
	MaxOverrideReasonLength = 1024
	MaxClearedRelationships = 500
)

// BlockingRelationshipID returns the stable UUID-shaped identifier of one uncertain graph edge.
//
// The identifier is derived from the edge's canonical identity rather than from a stored column:
// `resource_relationships` has no separate id (its primary key is the tuple), and inventing a
// second identity table would compete with Issue #40. The derivation is a name-based UUID:
// SHA-256 over the tuple, first 16 bytes, version 8 and the RFC 4122 variant. It is deterministic
// across processes and restarts, so a plan's frozen snapshot and a later override name the same
// edge with the same value.
func BlockingRelationshipID(relationship ResourceRelationship) string {
	digest := sha256.Sum256([]byte(string(relationship.FromResourceID) + "\x00" +
		string(relationship.RelationshipType) + "\x00" + string(relationship.ToResourceID)))
	bytes := digest[:16]
	bytes[6] = (bytes[6] & 0x0f) | 0x80
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

// BlockingRelationshipIDs returns the sorted, de-duplicated identifiers of every uncertain
// relationship the plan's frozen snapshot still blocks.
func BlockingRelationshipIDs(impact ImpactSnapshot) []string {
	seen := make(map[string]struct{}, len(impact.BlockedRelationships))
	ids := make([]string, 0, len(impact.BlockedRelationships))
	for _, relationship := range impact.BlockingRelationships() {
		id := BlockingRelationshipID(relationship)
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// NormalizeClearedRelationshipIDs validates the override's cleared list and returns it sorted and
// de-duplicated.
//
// The list must be non-empty, bounded by the contract and free of duplicate identifiers: a
// duplicated id would make a set comparison ambiguous and would let a caller pad the list.
func NormalizeClearedRelationshipIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("an emergency override must clear at least one relationship")
	}
	if len(ids) > MaxClearedRelationships {
		return nil, fmt.Errorf("an emergency override may clear at most %d relationships", MaxClearedRelationships)
	}
	seen := make(map[string]struct{}, len(ids))
	normalized := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.ToLower(strings.TrimSpace(raw))
		if len(id) != 36 {
			return nil, fmt.Errorf("cleared relationship id %q is not a UUID-shaped identifier", raw)
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, fmt.Errorf("cleared relationship id %q is listed twice", raw)
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
	}
	sort.Strings(normalized)
	return normalized, nil
}

// OverrideClearsExactly reports whether the override names exactly the plan's blocking set.
//
// "Exactly" is the Issue #25 rule: the override is limited to the Unverified/Stale block the plan
// froze. Listing a subset would authorize execution while an uncertain edge remains; listing an
// edge the plan does not block would widen the override beyond what the reviewer saw.
func OverrideClearsExactly(cleared []string, impact ImpactSnapshot) bool {
	normalized, err := NormalizeClearedRelationshipIDs(cleared)
	if err != nil {
		return false
	}
	expected := BlockingRelationshipIDs(impact)
	if len(normalized) != len(expected) {
		return false
	}
	for index := range normalized {
		if normalized[index] != expected[index] {
			return false
		}
	}
	return true
}
