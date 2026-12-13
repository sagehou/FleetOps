package domain_test

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

func TestCredentialExpiryPresets(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	for _, days := range []int{30, 90, 180, 365} {
		expiresAt, ok := domain.CredentialExpiryFromDays(days, now)
		if !ok || !expiresAt.Equal(now.Add(time.Duration(days)*24*time.Hour)) {
			t.Fatalf("%d-day expiry = %v, %v", days, expiresAt, ok)
		}
	}
	if _, ok := domain.CredentialExpiryFromDays(7, now); ok {
		t.Fatal("an undeclared expiry preset was accepted")
	}
}

func TestCredentialActiveAtChecksStatusAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	record := domain.AgentCredential{
		ID: "11111111-1111-4111-8111-111111111111", AgentID: "22222222-2222-4222-8222-222222222222",
		Kind: domain.CredentialKindStaticToken, Name: "static", Status: domain.CredentialStatusActive,
		ExpiresAt: &expires, CreatedBy: "33333333-3333-4333-8333-333333333333",
		CreatedAt: now, UpdatedAt: now,
	}
	if !record.ActiveAt(now) {
		t.Fatal("an active unexpired credential is not active")
	}
	if record.ActiveAt(expires) {
		t.Fatal("a credential is active at its exclusive expiry")
	}
	record.Status = domain.CredentialStatusRevoked
	revoked := now
	record.RevokedAt = &revoked
	if record.ActiveAt(now) {
		t.Fatal("a revoked credential is active")
	}
}

func TestCredentialValidationRejectsAPlaintextShapedHash(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	record := domain.AgentCredential{
		ID: "11111111-1111-4111-8111-111111111111", AgentID: "22222222-2222-4222-8222-222222222222",
		Kind: domain.CredentialKindStaticToken, Name: "static", Status: domain.CredentialStatusActive,
		CreatedBy: "33333333-3333-4333-8333-333333333333", CreatedAt: now, UpdatedAt: now,
		Secrets: []domain.CredentialSecret{{
			Hash: "fms_not-a-hash", Fingerprint: "fingerprint-value",
			Purpose: domain.CredentialSecretPurposeStaticToken, CreatedAt: now,
		}},
	}
	if err := record.ValidateAt(now); err == nil {
		t.Fatal("a plaintext-shaped secret hash was accepted")
	}
	record.Secrets[0].Hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	record.Secrets[0].Purpose = domain.CredentialSecretPurposeClientSecret
	if err := record.ValidateAt(now); err == nil {
		t.Fatal("a static credential with a client-secret purpose was accepted")
	}
}
