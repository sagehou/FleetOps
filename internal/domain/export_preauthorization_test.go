package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestExportPreauthorizationAddsCoreCategoriesAndDerivesStatus pins the grant's two structural
// rules: the core evidence kinds are always present, and expiry is derived rather than stored.
func TestExportPreauthorizationAddsCoreCategoriesAndDerivesStatus(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	owner := domain.UserID("user-owner")
	request := domain.ExportPreauthorizationRequest{
		ID:           "11111111-1111-4111-8111-111111111111",
		Grantee:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID: &owner,
		Scope:        []domain.ResourceScope{domain.InstanceScope()},
		Categories:   []domain.EvidenceKind{domain.EvidenceKindLogFragment},
		CreatedBy:    domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		ExpiresAt:    now.Add(90 * 24 * time.Hour),
	}
	request.AllowUnscanned = true
	grant, err := domain.NewExportPreauthorization(request, now)
	if err != nil {
		t.Fatalf("NewExportPreauthorization: %v", err)
	}
	for _, core := range domain.CoreExportEvidenceKinds {
		if !grant.AllowsCategory(core) {
			t.Errorf("core category %q is missing from the grant", core)
		}
	}
	if !grant.ActiveAt(now) {
		t.Fatal("a fresh grant must be active")
	}
	if grant.StatusAt(now.Add(91*24*time.Hour)) != domain.ExportPreauthorizationExpired {
		t.Fatal("a grant past its expiry must report expired without a stored status update")
	}
	if !grant.CoversScope([]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}}) {
		t.Error("an instance-scoped grant must cover a node target")
	}
	if !grant.AllowUnscanned {
		t.Error("the explicit Q294 policy confirmation was not frozen")
	}
}

// TestExportPreauthorizationRefusesAESAndMissingOwner proves the two values the MCP surface must
// never represent: an AES-256 grant and an Agent grant without its owning user.
func TestExportPreauthorizationRefusesAESAndMissingOwner(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	base := domain.ExportPreauthorization{
		ID:          "22222222-2222-4222-8222-222222222222",
		GranteeKind: contract.PrincipalKindAgent,
		GranteeID:   "agent-1",
		Scope:       []domain.ResourceScope{domain.InstanceScope()},
		Categories:  append([]domain.EvidenceKind(nil), domain.CoreExportEvidenceKinds...),
		Format:      contract.ExportFormatAES256Zip,
		CreatedBy:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		CreatedAt:   now,
		ExpiresAt:   now.Add(30 * 24 * time.Hour),
	}
	if err := base.Validate(); err == nil {
		t.Fatal("an AES-256 grant must be refused")
	}

	owner := domain.UserID("user-owner")
	base.Format = contract.ExportFormatStrictRedactedZip
	base.OwningUserID = nil
	if err := base.Validate(); err == nil {
		t.Fatal("an Agent grant without its owning user must be refused")
	}
	base.OwningUserID = &owner
	if err := base.Validate(); err != nil {
		t.Fatalf("a strict Agent grant with an owner must validate: %v", err)
	}
}

// TestExportPreauthorizationRevokeIsTerminal proves revocation is one-way and keeps a reason.
func TestExportPreauthorizationRevokeIsTerminal(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	grant := domain.ExportPreauthorization{
		ID:          "33333333-3333-4333-8333-333333333333",
		GranteeKind: contract.PrincipalKindUser,
		GranteeID:   "user-1",
		Scope:       []domain.ResourceScope{domain.InstanceScope()},
		Categories:  append([]domain.EvidenceKind(nil), domain.CoreExportEvidenceKinds...),
		Format:      contract.ExportFormatStrictRedactedZip,
		CreatedBy:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		CreatedAt:   now,
		ExpiresAt:   now.Add(30 * 24 * time.Hour),
	}
	by := domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"}
	if err := grant.Revoke(by, "no longer needed", now.Add(time.Hour)); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if grant.StatusAt(now.Add(2*time.Hour)) != domain.ExportPreauthorizationRevoked {
		t.Fatal("a revoked grant must report revoked")
	}
	if err := grant.Revoke(by, "again", now.Add(2*time.Hour)); err == nil {
		t.Fatal("a second revocation must be refused")
	}
	if err := grant.Validate(); err != nil {
		t.Fatalf("a revoked grant must still validate: %v", err)
	}
}

// TestExportPreauthorizationRejectsAnUnknownCategory keeps the whitelist a closed vocabulary.
func TestExportPreauthorizationRejectsAnUnknownCategory(t *testing.T) {
	t.Parallel()

	if _, err := domain.NormalizeExportCategories([]domain.EvidenceKind{"not_evidence"}); !errors.Is(err, domain.ErrEvidenceInvalid) {
		t.Fatalf("an unknown evidence category must be refused with ErrEvidenceInvalid: %v", err)
	}
}
