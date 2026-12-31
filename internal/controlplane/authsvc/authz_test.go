package authsvc_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestRoleAuthorizationNegatives(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)

	_, operator := createUser(t, service, clock, ownerCtx, "operator", domain.RoleOperator)
	operatorCtx := contextFor(operator)
	if _, err := service.CreateUser(ctx, operatorCtx, app.UserCreateInput{
		Username: "forbidden", DisplayName: "Forbidden", Role: domain.RoleViewer,
	}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("operator CreateUser was not denied: %v", err)
	}
	if _, err := service.ListUsers(ctx, operatorCtx, app.PageRequest{}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("operator ListUsers was not denied: %v", err)
	}

	_, admin := createUser(t, service, clock, ownerCtx, "administrator", domain.RoleAdmin)
	adminCtx := contextFor(admin)
	if _, err := service.CreateUser(ctx, adminCtx, app.UserCreateInput{
		Username: "second-owner", DisplayName: "Second Owner", Role: domain.RoleOwner,
	}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("admin was allowed to create an owner: %v", err)
	}
	if _, err := service.ResetUserCredentials(ctx, adminCtx, owner.User.ID, newPassword, "recovery"); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("admin was allowed to reset an owner: %v", err)
	}
	role := domain.RoleViewer
	if _, err := service.UpdateUser(ctx, adminCtx, owner.User.ID, app.UserPatchInput{Role: &role}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("admin was allowed to change an owner: %v", err)
	}
	_, secondAdmin := createUser(t, service, clock, ownerCtx, "admin-two", domain.RoleAdmin)
	secondDisabled := domain.UserStatusDisabled
	if _, err := service.UpdateUser(ctx, adminCtx, secondAdmin.User.ID, app.UserPatchInput{Status: &secondDisabled}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("an admin was allowed to change another administrator: %v", err)
	}

	_, viewer := createUser(t, service, clock, ownerCtx, "observer", domain.RoleViewer)
	if _, err := service.ListUsers(ctx, contextFor(viewer), app.PageRequest{}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Errorf("viewer ListUsers was not denied: %v", err)
	}

	adminRole := domain.RoleAdmin
	if _, err := service.UpdateUser(ctx, ownerCtx, owner.User.ID, app.UserPatchInput{Role: &adminRole}); authErrorCode(t, err) != app.AuthCodeConflict {
		t.Errorf("self role change was not rejected: %v", err)
	}
	disabled := domain.UserStatusDisabled
	if _, err := service.UpdateUser(ctx, ownerCtx, operator.User.ID, app.UserPatchInput{Status: &disabled}); err != nil {
		t.Fatalf("disable operator: %v", err)
	}
	if _, err := service.Authenticate(ctx, operator.SessionToken, testOrigin); err == nil {
		t.Error("the operator session survived deactivation")
	}
}

func TestAdminResetUserCredentials(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	created, operator := createUser(t, service, clock, ownerCtx, "operator", domain.RoleOperator)

	result, err := service.ResetUserCredentials(ctx, ownerCtx, created.User.ID, "new-temporary-credential", "operator lost the factor")
	if err != nil {
		t.Fatalf("ResetUserCredentials: %v", err)
	}
	if result.RevokedSessions < 1 {
		t.Errorf("revoked sessions = %d, want at least the operator's session", result.RevokedSessions)
	}
	if _, err := service.Authenticate(ctx, operator.SessionToken, testOrigin); err == nil {
		t.Error("the operator session survived a credential reset")
	}
	if _, err := service.Login(ctx, app.LoginInput{Username: "operator", Password: created.TemporaryPassword, Origin: testOrigin}); err == nil {
		t.Error("the replaced temporary credential still authenticates")
	}
	if _, err := service.Login(ctx, app.LoginInput{Username: "operator", Password: "new-temporary-credential", Origin: testOrigin}); err != nil {
		t.Fatalf("the new temporary credential does not authenticate: %v", err)
	}
}

func TestCreateUserRules(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)

	created, err := service.CreateUser(ctx, ownerCtx, app.UserCreateInput{
		Username: "duplicate", DisplayName: "Duplicate", Role: domain.RoleViewer,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if len(created.TemporaryPassword) < 16 {
		t.Errorf("generated temporary credential is too short: %d", len(created.TemporaryPassword))
	}
	if _, err := service.CreateUser(ctx, ownerCtx, app.UserCreateInput{
		Username: "duplicate", DisplayName: "Duplicate", Role: domain.RoleViewer,
	}); authErrorCode(t, err) != app.AuthCodeConflict {
		t.Errorf("duplicate username was not rejected as a conflict: %v", err)
	}
	if _, err := service.CreateUser(ctx, ownerCtx, app.UserCreateInput{
		Username: "weak-user", DisplayName: "Weak", Role: domain.RoleViewer, TemporaryPassword: "short",
	}); authErrorCode(t, err) != app.AuthCodeValidationFailed {
		t.Errorf("a weak temporary credential was not rejected: %v", err)
	}
}

func TestCreateUserIdempotency(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	bodyHash := strings.Repeat("a", 64)
	input := app.UserCreateInput{
		Username: "idempotent", DisplayName: "Idempotent", Role: domain.RoleViewer,
		IdempotencyKey: "create-once", RequestHash: bodyHash,
	}
	first, err := service.CreateUser(ctx, ownerCtx, input)
	if err != nil {
		t.Fatalf("CreateUser first: %v", err)
	}
	replay, err := service.CreateUser(ctx, ownerCtx, input)
	if err != nil {
		t.Fatalf("CreateUser replay: %v", err)
	}
	if !replay.Replayed || replay.User.ID != first.User.ID {
		t.Errorf("replay = %+v, want the original account marked replayed", replay)
	}
	if replay.TemporaryPassword != "" {
		t.Error("a replay must not re-expose the one-time temporary credential")
	}
	input.RequestHash = strings.Repeat("b", 64)
	if _, err := service.CreateUser(ctx, ownerCtx, input); authErrorCode(t, err) != app.AuthCodeConflict {
		t.Errorf("a reused key with a different body was not rejected: %v", err)
	}
}

func TestListUsersPagination(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	for _, username := range []string{"alpha", "bravo", "charlie"} {
		createUser(t, service, clock, ownerCtx, username, domain.RoleViewer)
	}
	first, err := service.ListUsers(ctx, ownerCtx, app.PageRequest{Limit: 2})
	if err != nil {
		t.Fatalf("ListUsers first page: %v", err)
	}
	if len(first.Items) != 2 || !first.Page.HasMore || first.Page.NextCursor == "" {
		t.Fatalf("first page = %+v, want two items and a cursor", first)
	}
	second, err := service.ListUsers(ctx, ownerCtx, app.PageRequest{Limit: 2, Cursor: first.Page.NextCursor})
	if err != nil {
		t.Fatalf("ListUsers second page: %v", err)
	}
	if len(second.Items) != 2 || second.Page.HasMore {
		t.Fatalf("second page = %+v, want the remaining two items", second)
	}
	if _, err := service.ListUsers(ctx, ownerCtx, app.PageRequest{Cursor: "not-a-cursor"}); authErrorCode(t, err) != app.AuthCodeValidationFailed {
		t.Errorf("an invalid cursor was not rejected: %v", err)
	}
}

func TestAccountCreationRechecksManagerAndRecovery(t *testing.T) {
	t.Parallel()
	service, store, clock := newService(t)
	ctx := t.Context()
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	_, second := createUser(t, service, clock, owner, "other-owner", domain.RoleOwner)
	manager := contextFor(second)
	input := app.UserCreateInput{
		Username: "initial-scope", DisplayName: "Restricted", Role: domain.RoleViewer,
		IdempotencyKey: "new-account", RequestHash: strings.Repeat("a", 64),
	}
	first, err := service.CreateUser(ctx, manager, input)
	if err != nil || !domain.HasInstanceScope(first.User.Scopes) {
		t.Fatalf("omitted scope: %v", err)
	}
	// Keep a previously authenticated context after its authority has narrowed.
	if err := store.Auth().SetScopes(ctx, manager.User.ID, nil); err != nil {
		t.Fatal(err)
	}
	requireDenied := func(err error) {
		t.Helper()
		if problem, ok := app.AsAuthError(err); !ok || problem.Code != app.AuthCodePermissionDenied {
			t.Fatalf("expected current scope denial, got %v", err)
		}
	}
	replayed, err := service.CreateUser(ctx, manager, input)
	requireDenied(err)
	if replayed.User.ID != "" || replayed.TemporaryPassword != "" {
		t.Fatal("unauthorized replay disclosed the account")
	}
	input.Username, input.IdempotencyKey = "other-viewer", "other-account"
	_, err = service.CreateUser(ctx, manager, input)
	requireDenied(err)
	disabled, viewer := domain.UserStatusDisabled, domain.RoleViewer
	for _, patch := range []app.UserPatchInput{{Status: &disabled}, {Role: &viewer}} {
		_, err := service.UpdateUser(ctx, manager, owner.User.ID, patch)
		requireDenied(err)
	}
	_, err = service.ReplaceUserScopes(ctx, manager, owner.User.ID, []domain.ResourceScope{}, 1, "clear-owner")
	requireDenied(err)
	input.Scopes = []domain.ResourceScope{}
	input.RequestHash = strings.Repeat("b", 64)
	restricted, err := service.CreateUser(ctx, owner, input)
	if err != nil || len(restricted.User.Scopes) != 0 {
		t.Fatalf("explicit empty scope: %v", err)
	}
}
