// Package collector implements the Agent's read-only host collectors.
//
// #10 owns the metric and platform collection. Every read goes through a configured
// prefix so a test can present a synthetic /proc and /sys instead of depending on the
// runner's CPU, memory or filesystem. There is no shell, no argv and no write operation:
// a collector observes, it never changes the host.
//
// #18 adds the systemd inventory collector in systemd.go. It follows the same rule: it
// receives the typed adapter, maps its result onto contract inventory data and never
// touches a unit.
package collector

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// SystemdUnit is one collected unit, typed and bounded.
//
// It carries no Description, environment, command line or file content: the adapter never
// requests those properties, and this type has nowhere to put them. DisplayName is the unit
// name itself, which is a stable machine identifier rather than operator-written prose.
type SystemdUnit struct {
	// Name is the unit name, for example "nginx.service".
	Name string
	// Kind is "service" or "timer".
	Kind string
	// ActiveState is the systemd ActiveState as reported.
	ActiveState string
	// SubState is the systemd SubState as reported.
	SubState string
	// LoadState is the systemd LoadState as reported.
	LoadState string
	// UnitFileState is the systemd enablement state as reported.
	UnitFileState string
	// LastTrigger and NextTrigger are the reported activation instants.
	LastTrigger time.Time
	NextTrigger time.Time
}

// SystemdInventory is one systemd collection cycle.
//
// State reports what happened, and Units is only meaningful when it is available or
// restricted: a failed query returns no units because the answer is unknown, not because
// the host runs nothing. The distinction is the whole point of the type.
type SystemdInventory struct {
	// State is the observable availability of the capability.
	State adapters.CapabilityState
	// Detail is a stable machine-readable reason, never a localized sentence and never
	// raw command output.
	Detail string
	// CollectedAt is when the Agent ran the collection.
	CollectedAt time.Time
	// Units are the collected units, sorted by name.
	Units []SystemdUnit
}

// Available reports whether the inventory can be trusted as a complete answer.
func (i SystemdInventory) Available() bool {
	return i.State == adapters.CapabilityStateAvailable
}

// Empty reports whether an available collection found no registered unit.
//
// It is deliberately false for a non-available state: "we could not ask" is not "there are
// none", and a caller that folds the two produces the false claim this Issue exists to
// prevent.
func (i SystemdInventory) Empty() bool {
	return i.Available() && len(i.Units) == 0
}

// SystemdCollector collects the registered systemd scope.
type SystemdCollector struct {
	units adapters.SystemdUnits
	scope adapters.UnitScope
	now   func() time.Time
}

// SystemdConfig configures a SystemdCollector.
type SystemdConfig struct {
	// Units is the read-only adapter. It is required.
	Units adapters.SystemdUnits
	// Scope is the registered scope. It is required: a collector with no scope would be an
	// unbounded scan.
	Scope adapters.UnitScope
	// Now supplies the collection instant. A nil function uses the system clock.
	Now func() time.Time
}

// NewSystemdCollector validates the configuration.
func NewSystemdCollector(config SystemdConfig) (*SystemdCollector, error) {
	if config.Units == nil {
		return nil, errors.New("systemd collector requires an adapter")
	}
	if len(config.Scope.Patterns) == 0 {
		return nil, errors.New("systemd collector requires at least one registered pattern")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &SystemdCollector{
		units: config.Units,
		scope: config.Scope,
		now:   now,
	}, nil
}

// Collect performs one bounded inventory cycle.
//
// It never returns an error for a host condition: the four states are the result, not a
// failure. Only a cancelled context is returned as an error, because the caller asked to
// stop and must not receive a fabricated availability report.
func (c *SystemdCollector) Collect(ctx context.Context) (SystemdInventory, error) {
	now := c.now().UTC()
	if err := ctx.Err(); err != nil {
		return SystemdInventory{}, err
	}
	raw, err := c.units.ListUnits(ctx, c.scope)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return SystemdInventory{}, ctxErr
		}
		return SystemdInventory{
			State:       adapters.ClassifyCapabilityState(err),
			Detail:      stateDetail(err),
			CollectedAt: now,
			Units:       nil,
		}, nil
	}

	units := make([]SystemdUnit, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, unit := range raw {
		if invalidErr := validateUnit(unit); invalidErr != nil {
			// The adapter is supposed to validate already. A violation is a programming
			// error, not host data, so the cycle is reported as failed rather than silently
			// dropping the unit and claiming a complete snapshot. The returned error stays
			// nil on purpose: a host condition is a result, not a failure, and the caller
			// must not back off a loop over it.
			//nolint:nilerr // the invalid unit is reported as the cycle's state, not as an error:
			// a non-available inventory is a result, and returning an error would make the
			// scheduler back off over a condition the host will not repair.
			return SystemdInventory{
				State:       adapters.CapabilityStateFailed,
				Detail:      "invalid_unit",
				CollectedAt: now,
				Units:       nil,
			}, nil
		}
		if _, duplicate := seen[unit.Name]; duplicate {
			return SystemdInventory{
				State:       adapters.CapabilityStateFailed,
				Detail:      "duplicate_unit",
				CollectedAt: now,
				Units:       nil,
			}, nil
		}
		seen[unit.Name] = struct{}{}
		units = append(units, SystemdUnit{
			Name:          unit.Name,
			Kind:          unit.Kind,
			ActiveState:   unit.ActiveState,
			SubState:      unit.SubState,
			LoadState:     unit.LoadState,
			UnitFileState: unit.UnitFileState,
			LastTrigger:   pastInstant(unit.LastTrigger, now),
			NextTrigger:   scheduledInstant(unit.NextTrigger),
		})
	}

	return SystemdInventory{
		State:       adapters.CapabilityStateAvailable,
		Detail:      "collected",
		CollectedAt: now,
		Units:       units,
	}, nil
}

// maxClockSkew is how far in the future a *last* activation may be reported.
//
// A last activation describes something that already happened, so an instant beyond a small skew
// is a host clock problem rather than evidence. The bound is deliberately tight and applies only
// in that direction: a schedule legitimately points days or months ahead, and a symmetric bound
// would silently zero every weekly or monthly timer.
const maxClockSkew = 5 * time.Minute

// pastInstant keeps a reported activation instant that can describe something that already
// happened.
//
// It drops an instant before the Unix epoch, which no real systemd host reports, and one beyond a
// small clock skew in the future, which is a clock problem the operator should see rather than a
// value to publish as fact.
func pastInstant(instant, now time.Time) time.Time {
	if !believable(instant) {
		return time.Time{}
	}
	if instant.After(now.Add(maxClockSkew)) {
		return time.Time{}
	}
	return instant.UTC()
}

// scheduledInstant keeps a reported schedule instant.
//
// Only an impossible value is dropped: a next elapse may be a year away, so no upper bound is
// applied. Reaching a schedule that is already past is left to the reporter, because a countdown
// that has run out is information, not an error to hide.
func scheduledInstant(instant time.Time) time.Time {
	if !believable(instant) {
		return time.Time{}
	}
	return instant.UTC()
}

// believable reports whether an instant can describe a real host event at all.
func believable(instant time.Time) bool {
	if instant.IsZero() {
		return false
	}
	return !instant.Before(time.Unix(0, 0).UTC())
}

// stateDetail renders a bounded machine reason for a non-available state.
//
// It never carries command output: the reason is a stable code an operator can filter on,
// and the full classified error is logged separately by the caller.
func stateDetail(err error) string {
	switch {
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		return "systemd_absent"
	case errors.Is(err, adapters.ErrCapabilityRestricted):
		return "systemd_restricted"
	case errors.Is(err, adapters.ErrPermissionDenied):
		return "systemd_permission_denied"
	case errors.Is(err, adapters.ErrDenied):
		return "scope_denied"
	default:
		return "systemd_query_failed"
	}
}

// validateUnit re-checks a unit the adapter returned.
func validateUnit(unit adapters.UnitState) error {
	if unit.Name == "" {
		return errors.New("unit name is required")
	}
	switch unit.Kind {
	case "service", "timer":
	default:
		return fmt.Errorf("undeclared unit kind %q", unit.Kind)
	}
	if !strings.HasSuffix(unit.Name, "."+unit.Kind) {
		return fmt.Errorf("unit %q does not carry its declared kind %q", unit.Name, unit.Kind)
	}
	return nil
}

// Resources maps the inventory onto contract Resource records.
//
// Every returned unit becomes one `systemd_unit` resource with the reported state in its
// display name? No: the display name is the unit name, and the states travel as metric
// samples. Keeping the identity and the state apart is what lets a state change update a
// value without renaming the resource.
func (i SystemdInventory) Resources(nodeID domain.NodeID, batchObservedAt time.Time) []domain.Resource {
	if !i.Available() {
		return nil
	}
	observedAt := i.CollectedAt
	if observedAt.IsZero() {
		observedAt = batchObservedAt
	}
	resources := make([]domain.Resource, 0, len(i.Units))
	for _, unit := range i.Units {
		resources = append(resources, domain.Resource{
			ID:          UnitResourceID(nodeID, unit.Name),
			Kind:        contract.ResourceKindSystemdUnit,
			NodeID:      &nodeID,
			DisplayName: unit.Name,
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: observedAt,
			},
		})
	}
	return resources
}

// Relationships returns the typed edges implied by this unit inventory.
//
// A unit is contained by its node and runs on it. Both directions are declared kinds, and both
// are useful: containment drives ownership filtering while `runs_on` drives placement and impact
// analysis. An unavailable collection returns no edges rather than an empty graph claim.
func (i SystemdInventory) Relationships(nodeID domain.NodeID,
	batchObservedAt time.Time) []domain.RelationshipObservation {
	if !i.Available() {
		return nil
	}
	observedAt := i.CollectedAt
	if observedAt.IsZero() {
		observedAt = batchObservedAt
	}
	nodeResourceID := domain.ResourceID(nodeID)
	edges := make(map[domain.RelationshipKey]domain.RelationshipObservation, len(i.Units)*2)
	add := func(from, to domain.ResourceID, kind domain.RelationshipType) {
		if from == "" || to == "" || from == to {
			return
		}
		key := domain.RelationshipKey{From: from, To: to, Type: kind}
		if _, exists := edges[key]; exists {
			return
		}
		edges[key] = domain.RelationshipObservation{
			FromResourceID: from,
			ToResourceID:   to,
			Type:           kind,
			Source:         domain.RelationshipSourceAgentDiscovery,
			Visibility:     domain.RelationshipVisibilityUnverified,
			ObservedAt:     observedAt,
		}
	}
	for _, unit := range i.Units {
		unitID := UnitResourceID(nodeID, unit.Name)
		add(nodeResourceID, unitID, domain.RelationshipTypeContains)
		add(unitID, nodeResourceID, domain.RelationshipTypeRunsOn)
	}
	out := make([]domain.RelationshipObservation, 0, len(edges))
	for _, edge := range edges {
		out = append(out, edge)
	}
	sort.Slice(out, func(left, right int) bool {
		if out[left].FromResourceID != out[right].FromResourceID {
			return out[left].FromResourceID < out[right].FromResourceID
		}
		if out[left].Type != out[right].Type {
			return out[left].Type < out[right].Type
		}
		return out[left].ToResourceID < out[right].ToResourceID
	})
	return out
}

// UnitResourceID is the stable Resource identity of one unit on one node.
//
// The identity is a name-based UUID over the node and unit name, so a rediscovered unit
// keeps its ID across restarts and re-enrollments while the same unit name on two nodes is
// two different resources. It follows Issue #40's rule that a display name is metadata and
// the identity is stable, without waiting for that Issue's graph storage to land: the value
// is derived deterministically here, so the graph can adopt it unchanged.
func UnitResourceID(nodeID domain.NodeID, unitName string) domain.ResourceID {
	return stableUUID("fleetops:systemd-unit:" + nodeID + ":" + unitName)
}

// stableUUID derives a name-based UUID from a stable input.
//
// A random UUID would be wrong here: a unit rediscovered after a restart must map onto the
// same resource, or every collection cycle would create a duplicate identity for a unit
// that never changed. SHA-256 truncated to 16 bytes gives that stability, and the version
// and variant bits are set so the value is a well-formed UUID the contract accepts.
func stableUUID(name string) string {
	sum := sha256.Sum256([]byte(name))
	var raw [16]byte
	copy(raw[:], sum[:16])
	// Version 5 (name-based, SHA-1 namespace in the RFC; the version marks the derivation
	// scheme, not the hash) and the RFC 4122 variant bits.
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}
