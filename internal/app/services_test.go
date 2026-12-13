package app_test

import (
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestUnresolvedAgentCapabilityFailsClosed covers the fail-open regression: an Agent actor whose
// grants were never resolved must not be treated as holding every capability.
func TestUnresolvedAgentCapabilityFailsClosed(t *testing.T) {
	t.Parallel()

	unresolved := app.Actor{Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"}}
	allowed, err := unresolved.HasCapability(contract.AgentCapabilityKindMetrics)
	if allowed {
		t.Error("an unresolved Agent actor was allowed a capability")
	}
	if !errors.Is(err, app.ErrGrantsUnresolved) {
		t.Errorf("unresolved capability error = %v, want ErrGrantsUnresolved", err)
	}

	resolved := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-2"},
		GrantsResolved: true,
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindMetrics},
	}
	if allowed, err := resolved.HasCapability(contract.AgentCapabilityKindMetrics); !allowed || err != nil {
		t.Errorf("resolved capability = (%v, %v), want (true, nil)", allowed, err)
	}
	if allowed, err := resolved.HasCapability(contract.AgentCapabilityKindInventory); allowed || err != nil {
		t.Errorf("absent capability = (%v, %v), want (false, nil)", allowed, err)
	}
}
