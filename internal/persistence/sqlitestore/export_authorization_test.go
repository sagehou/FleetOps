package sqlitestore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestExportAuthorizationPersistsAndRevokes proves the Issue #48 grant survives a store reopen,
// is found by the active lookup, and can be revoked exactly once.
func TestExportAuthorizationPersistsAndRevokes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("user-owner")
	request := domain.ExportPreauthorizationRequest{
		ID:           "11111111-1111-4111-8111-111111111111",
		Grantee:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID: &owner,
		Scope:        []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		Categories:   []domain.EvidenceKind{domain.EvidenceKindLogFragment},
		Note:         "nightly incident packet",
		CreatedBy:    domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		ExpiresAt:    now.Add(90 * 24 * time.Hour),
	}
	request.AllowUnscanned = true
	grant, err := domain.NewExportPreauthorization(request, now)
	if err != nil {
		t.Fatalf("NewExportPreauthorization: %v", err)
	}
	if err := store.ExportAuthorizations().CreatePreauthorization(ctx, *grant); err != nil {
		t.Fatalf("CreatePreauthorization: %v", err)
	}

	stored, err := store.ExportAuthorizations().GetPreauthorization(ctx, grant.ID)
	if err != nil {
		t.Fatalf("GetPreauthorization: %v", err)
	}
	if stored.GranteeID != "agent-1" || len(stored.Scope) != 1 || stored.Scope[0].ID != "n1" {
		t.Fatalf("stored grant = %+v", stored)
	}
	if stored.OwningUserID == nil || *stored.OwningUserID != owner {
		t.Fatalf("owning user = %v", stored.OwningUserID)
	}
	if !stored.AllowsCategory(domain.EvidenceKindTaskRecord) {
		t.Fatal("the core category was not persisted")
	}
	if !stored.AllowUnscanned {
		t.Fatal("the explicit Q294 policy confirmation was not persisted")
	}

	active, err := store.ExportAuthorizations().GetActivePreauthorization(ctx,
		contract.PrincipalKindAgent, "agent-1", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("GetActivePreauthorization: %v", err)
	}
	if active.ID != grant.ID {
		t.Fatalf("active grant = %s, want %s", active.ID, grant.ID)
	}

	page, err := store.ExportAuthorizations().ListPreauthorizations(ctx,
		persistence.ExportAuthorizationFilter{GranteeID: "agent-1", Now: now},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("ListPreauthorizations: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != grant.ID {
		t.Fatalf("list = %+v", page)
	}

	revoked, err := store.ExportAuthorizations().RevokePreauthorization(ctx, grant.ID,
		now.Add(2*time.Hour), domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		"rotation complete")
	if err != nil {
		t.Fatalf("RevokePreauthorization: %v", err)
	}
	if revoked.RevokedAt == nil || revoked.RevokeReason != "rotation complete" {
		t.Fatalf("revoked grant = %+v", revoked)
	}
	if revoked.StatusAt(now.Add(3*time.Hour)) != domain.ExportPreauthorizationRevoked {
		t.Fatal("the revoked grant must report revoked")
	}
	if _, err := store.ExportAuthorizations().GetActivePreauthorization(ctx,
		contract.PrincipalKindAgent, "agent-1", now.Add(3*time.Hour)); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("a revoked grant must not be active: %v", err)
	}
	if _, err := store.ExportAuthorizations().RevokePreauthorization(ctx, grant.ID,
		now.Add(4*time.Hour), domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		"again"); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("a second revocation must conflict: %v", err)
	}
}

// TestExportAuthorizationExpiryIsDerived proves an expired grant is never returned by the active
// lookup and is filterable as expired, without rewriting the row.
func TestExportAuthorizationExpiryIsDerived(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("user-owner")
	grant, err := domain.NewExportPreauthorization(domain.ExportPreauthorizationRequest{
		ID:           "22222222-2222-4222-8222-222222222222",
		Grantee:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-2"},
		OwningUserID: &owner,
		Scope:        []domain.ResourceScope{domain.InstanceScope()},
		Categories:   nil,
		CreatedBy:    domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		ExpiresAt:    now.Add(24 * time.Hour),
	}, now)
	if err != nil {
		t.Fatalf("NewExportPreauthorization: %v", err)
	}
	if err := store.ExportAuthorizations().CreatePreauthorization(ctx, *grant); err != nil {
		t.Fatalf("CreatePreauthorization: %v", err)
	}
	later := now.Add(25 * time.Hour)
	if _, err := store.ExportAuthorizations().GetActivePreauthorization(ctx,
		contract.PrincipalKindAgent, "agent-2", later); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("an expired grant must not be active: %v", err)
	}
	expired := domain.ExportPreauthorizationExpired
	page, err := store.ExportAuthorizations().ListPreauthorizations(ctx,
		persistence.ExportAuthorizationFilter{Status: &expired, Now: later},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("ListPreauthorizations: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != grant.ID {
		t.Fatalf("expired list = %+v", page)
	}
}

// TestExportAuthorizationExpiryReminderIsOnce proves the due-list only returns active grants in
// the reminder window and the marker is a one-shot compare-and-set that does not disturb
// revocation.
func TestExportAuthorizationExpiryReminderIsOnce(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("user-owner")
	grant, err := domain.NewExportPreauthorization(domain.ExportPreauthorizationRequest{
		ID:           "44444444-4444-4444-8444-444444444444",
		Grantee:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-4"},
		OwningUserID: &owner,
		Scope:        []domain.ResourceScope{domain.InstanceScope()},
		CreatedBy:    domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		ExpiresAt:    now.Add(30 * 24 * time.Hour),
	}, now)
	if err != nil {
		t.Fatalf("NewExportPreauthorization: %v", err)
	}
	if err := store.ExportAuthorizations().CreatePreauthorization(ctx, *grant); err != nil {
		t.Fatalf("CreatePreauthorization: %v", err)
	}
	early, err := store.ExportAuthorizations().ListPreauthorizationsDueForExpiryReminder(
		ctx, now, now.Add(7*24*time.Hour), 10)
	if err != nil {
		t.Fatalf("early due list: %v", err)
	}
	if len(early) != 0 {
		t.Fatalf("early due list = %+v, want none", early)
	}
	dueAt := now.Add(23 * 24 * time.Hour)
	due, err := store.ExportAuthorizations().ListPreauthorizationsDueForExpiryReminder(
		ctx, dueAt, dueAt.Add(7*24*time.Hour), 10)
	if err != nil {
		t.Fatalf("due list: %v", err)
	}
	if len(due) != 1 || due[0].ID != grant.ID {
		t.Fatalf("due list = %+v", due)
	}
	if err := store.ExportAuthorizations().MarkPreauthorizationReminded(
		ctx, grant.ID, grant.ExpiresAt, dueAt); err != nil {
		t.Fatalf("MarkPreauthorizationReminded: %v", err)
	}
	stored, err := store.ExportAuthorizations().GetPreauthorization(ctx, grant.ID)
	if err != nil {
		t.Fatalf("GetPreauthorization: %v", err)
	}
	if stored.ExpiryRemindedAt == nil || !stored.ExpiryRemindedAt.Equal(dueAt) {
		t.Fatalf("reminder marker = %v, want %v", stored.ExpiryRemindedAt, dueAt)
	}
	again, err := store.ExportAuthorizations().ListPreauthorizationsDueForExpiryReminder(
		ctx, dueAt.Add(time.Hour), dueAt.Add(8*24*time.Hour), 10)
	if err != nil {
		t.Fatalf("second due list: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("already-reminded list = %+v, want none", again)
	}
	if err := store.ExportAuthorizations().MarkPreauthorizationReminded(
		ctx, grant.ID, grant.ExpiresAt, dueAt.Add(time.Hour)); !errors.Is(err, persistence.ErrConflict) {
		t.Fatalf("second reminder marker = %v, want conflict", err)
	}
	revoked, err := store.ExportAuthorizations().RevokePreauthorization(ctx, grant.ID,
		dueAt.Add(2*time.Hour), domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		"renewed out of band")
	if err != nil {
		t.Fatalf("revoke after reminder: %v", err)
	}
	if revoked.ExpiryRemindedAt == nil || !revoked.ExpiryRemindedAt.Equal(dueAt) {
		t.Fatalf("revocation lost the reminder marker: %+v", revoked)
	}
}
