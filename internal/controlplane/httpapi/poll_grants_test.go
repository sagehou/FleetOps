package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneagents "github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestClaimWaitRechecksGrants(t *testing.T) {
	clone := func(a app.Actor) app.Actor {
		c := a
		c.Permissions = slices.Clone(a.Permissions)
		c.Capabilities = slices.Clone(a.Capabilities)
		c.Scopes = slices.Clone(a.Scopes)
		c.AcceptedLocales = slices.Clone(a.AcceptedLocales)
		if a.OwningUserID != nil {
			owner := *a.OwningUserID
			c.OwningUserID = &owner
		}
		return c
	}
	mutate := func(fn func(*app.Actor)) func(*testing.T, *Server, app.Actor) {
		return func(_ *testing.T, s *Server, a app.Actor) {
			s.cfg.AgentRefresh = func(context.Context, string) (app.Actor, error) {
				next := a
				fn(&next)
				return next, nil
			}
		}
	}
	refreshErr := func(err error) func(*testing.T, *Server, app.Actor) {
		return func(_ *testing.T, s *Server, _ app.Actor) {
			s.cfg.AgentRefresh = func(context.Context, string) (app.Actor, error) {
				return app.Actor{}, err
			}
		}
	}
	otherOwner := "changed-owner"
	cases := []struct {
		name  string
		setup func(*testing.T, *Server, app.Actor)
	}{
		{"owner changed", mutate(func(a *app.Actor) { a.OwningUserID = &otherOwner })},
		{"principal changed", mutate(func(a *app.Actor) {
			a.Principal = domain.Principal{Kind: domain.PrincipalKindUser, ID: "another-principal"}
		})},
		{"permission removed", mutate(func(a *app.Actor) { a.Permissions = nil })},
		{"scope removed", mutate(func(a *app.Actor) { a.Scopes = nil })},
		{"capability removed", mutate(func(a *app.Actor) { a.Capabilities = nil })},
		{"unresolved", mutate(func(a *app.Actor) { a.GrantsResolved = false })},
		{"identity invalid", refreshErr(controlplaneagents.ErrInvalidToken)},
		{"refresh failure", refreshErr(errors.New("refresh failed"))},
		{"missing refresher", func(_ *testing.T, s *Server, _ app.Actor) { s.cfg.AgentRefresh = nil }},
		{"write freeze", func(t *testing.T, s *Server, a app.Actor) {
			marker := filepath.Join(t.TempDir(), "write-freeze")
			s.cfg.WriteFreezeFile = marker
			s.cfg.AgentRefresh = func(context.Context, string) (app.Actor, error) {
				return a, os.WriteFile(marker, nil, 0o600)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, actor, service := pollFixture()
				original := clone(actor)
				tc.setup(t, server, actor)
				request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/claim", nil)
				input := app.ClaimInput{AgentID: actor.Principal.ID, WaitSeconds: 2}
				if _, err := server.pollClaim(request, actor, input); err == nil {
					t.Fatal("pollClaim succeeded, want an error")
				}
				if service.calls != 1 {
					t.Fatalf("ClaimTask calls = %d, want 1", service.calls)
				}
				if !reflect.DeepEqual(actor, original) {
					t.Fatal("pollClaim mutated the original actor")
				}
			})
		})
	}
}
