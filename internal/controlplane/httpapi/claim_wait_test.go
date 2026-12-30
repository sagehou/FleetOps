package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

type pollTaskService struct {
	app.TaskService
	calls  int
	result app.TaskClaim
	err    error
	actor  app.Actor
	input  app.ClaimInput
}

func (p *pollTaskService) ClaimTask(_ context.Context, actor app.Actor, input app.ClaimInput) (app.TaskClaim, error) {
	p.calls++
	p.actor = actor
	p.input = input
	return p.result, p.err
}

func waitClaimInput(actor app.Actor, wait domain.Seconds) app.ClaimInput {
	return app.ClaimInput{
		AgentID:               actor.Principal.ID,
		WaitSeconds:           wait,
		SupportedCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
	}
}

func pollFixture() (*Server, app.Actor, *pollTaskService) {
	owner := "owner"
	actor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent"},
		OwningUserID:   &owner,
		GrantsResolved: true,
		Permissions:    []domain.Permission{domain.PermissionResourcesRead},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node"}},
		Transport:      domain.TransportAgent,
	}
	service := &pollTaskService{}
	return &Server{cfg: Config{
		Tasks: service,
		AgentRefresh: func(context.Context, string) (app.Actor, error) {
			return actor, nil
		},
	}}, actor, service
}

func TestClaimWaitRefreshDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, actor, service := pollFixture()
		server.cfg.AgentRefresh = func(_ context.Context, id string) (app.Actor, error) {
			if id != actor.Principal.ID {
				t.Fatalf("refresh identity = %q", id)
			}
			time.Sleep(time.Second)
			return actor, nil
		}
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		got, err := server.pollClaim(req, actor, waitClaimInput(actor, 2))
		if err != nil || got.Task != nil || service.calls != 1 {
			t.Fatalf("expired during refresh: calls %d, error %v", service.calls, err)
		}
	})
}

func TestClaimWaitDoesNotWaitForEmptyDeclaration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			capabilities []domain.AgentCapabilityKind
			nonNil       bool
		}{
			{name: "explicit empty", capabilities: []domain.AgentCapabilityKind{}, nonNil: true},
			{name: "nil", capabilities: nil},
		} {
			server, actor, service := pollFixture()
			refreshes := 0
			server.cfg.AgentRefresh = func(context.Context, string) (app.Actor, error) {
				refreshes++
				return actor, nil
			}
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			input := waitClaimInput(actor, 25)
			input.SupportedCapabilities = tc.capabilities
			got, err := server.pollClaim(req, actor, input)
			if err != nil || got.Task != nil || service.calls != 1 || refreshes != 0 {
				t.Fatalf("%s: claim=%+v err=%v calls=%d refreshes=%d, want one immediate empty call",
					tc.name, got, err, service.calls, refreshes)
			}
			if tc.nonNil && (service.input.SupportedCapabilities == nil || len(service.input.SupportedCapabilities) != 0) {
				t.Fatalf("%s: service capabilities = %#v, want non-nil empty", tc.name, service.input.SupportedCapabilities)
			}
		}
	})
}
