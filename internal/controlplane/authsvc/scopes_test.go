package authsvc_test

import (
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func TestUserScopeGrantReplayAndAccountRecovery(t *testing.T) {
	t.Parallel()
	service, store, clock := newService(t)
	ctx := t.Context()
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	created, _ := createUser(t, service, clock, owner, "scope-reader", domain.RoleViewer)
	id := created.User.ID
	node, err := domain.NewNode("29000000-0000-4000-8000-000000000001", "grant-target", clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatal(err)
	}
	scope := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: node.ID}
	base, err := service.UserScopes(ctx, owner, id)
	if err != nil {
		t.Fatal(err)
	}
	wantError := func(err error, code string) {
		t.Helper()
		if problem, ok := app.AsAuthError(err); !ok || problem.Code != code {
			t.Fatalf("expected %s, got %v", code, err)
		}
	}
	for _, invalid := range [][]domain.ResourceScope{
		nil, {scope, scope}, {scope, {Type: contract.ScopeTypeNode, ID: "29000000-0000-4000-8000-000000000002"}},
	} {
		_, err := service.ReplaceUserScopes(ctx, owner, id, invalid, base.Version, "scope-01")
		wantError(err, app.AuthCodeValidationFailed)
	}
	scopes := []domain.ResourceScope{scope}
	_, err = service.ReplaceUserScopes(ctx, owner, owner.User.ID, scopes, base.Version, "scope-01")
	wantError(err, app.AuthCodePermissionDenied)
	first, err := service.ReplaceUserScopes(ctx, owner, id, scopes, base.Version, "scope-01")
	if err != nil || first.Replayed || first.Value.Version <= base.Version || !slices.Equal(first.Value.Scopes, scopes) {
		t.Fatalf("replace failed: %+v %v", first, err)
	}
	empty := []domain.ResourceScope{}
	_, err = service.ReplaceUserScopes(ctx, owner, id, empty, base.Version, "scope-01")
	wantError(err, app.AuthCodeIdempotencyConflict)
	_, err = service.ReplaceUserScopes(ctx, owner, id, empty, base.Version, "scope-02")
	wantError(err, app.AuthCodeConflict)
	for _, status := range []domain.UserStatus{domain.UserStatusDisabled, domain.UserStatusActive} {
		if _, err := service.UpdateUser(ctx, owner, id, app.UserPatchInput{Status: &status}); err != nil {
			t.Fatal(err)
		}
	}
	replayed, err := service.ReplaceUserScopes(ctx, owner, id, scopes, base.Version, "scope-01")
	if err != nil || !replayed.Replayed || replayed.Value.Version != first.Value.Version {
		t.Fatalf("original revision not replayed: %v", err)
	}
	current, err := service.UserScopes(ctx, owner, id)
	if err != nil || current.Version <= first.Value.Version || current.Scopes == nil || len(current.Scopes) != 0 {
		t.Fatalf("recovery or replay revived old scopes: %+v %v", current, err)
	}
	if err := store.Auth().SetScopes(ctx, owner.User.ID, nil); err != nil {
		t.Fatal(err)
	}
	_, err = service.ReplaceUserScopes(ctx, owner, id, scopes, base.Version, "scope-01")
	wantError(err, app.AuthCodePermissionDenied)
}
