package authsvc_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestOIDCChallengeRevocation(t *testing.T) {
	ctx := context.Background()
	first, second := newMockOIDC(t), newMockOIDC(t)
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) {
		cfg.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: first.server.Client()}
	})
	_, secret := setupOwner(t, service, clock)
	session := loginWithTOTP(t, service, clock, secret)
	owner := contextFor(session)
	provider := createMockProvider(t, service, owner, first)
	input := providerInput(provider)
	input.TrustIDPMFA = false
	update := func(enabled bool) error {
		settings := input
		settings.Enabled = enabled
		_, err := service.UpdateProvider(ctx, owner, provider.ID, settings)
		return err
	}
	if err := update(true); err != nil {
		t.Fatal(err)
	}
	alternate := input
	alternate.Slug, alternate.Issuer = "alternate", second.issuer()
	other, err := service.CreateProvider(ctx, owner, alternate)
	if err != nil {
		t.Fatal(err)
	}
	link := func(mock *mockOIDC, id string) {
		t.Helper()
		state := mock.begin(t, service, id, ownerPassword, &owner)
		if result, err := mock.complete(service, state); err != nil || !result.Linked {
			t.Fatalf("link: %v", err)
		}
	}
	link(first, provider.ID)
	link(second, other.ID)
	pending := func(mock *mockOIDC, id string) string {
		t.Helper()
		state := mock.begin(t, service, id, "", nil)
		result, err := mock.complete(service, state)
		if err != nil || result.MFAPending == nil || result.MFAPending.NextStep != app.MFANextStepVerify {
			t.Fatalf("expected local verification: %v", err)
		}
		return result.MFAPending.ChallengeID
	}
	verify := func(id string, allowed bool) {
		t.Helper()
		code, err := auth.TOTPCode(secret, auth.TOTPStep(clock.Now()))
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
			ChallengeID: id, Binding: id, Code: code, Method: domain.MFAMethodTOTP, Origin: testOrigin,
		})
		if allowed {
			if err != nil || result.SessionToken == "" || result.Session.MFAMethod != domain.MFAMethodTOTP {
				t.Fatalf("unaffected challenge rejected: %v", err)
			}
		} else if authErrorCode(t, err) != app.AuthCodeMFAInvalid || result.SessionToken != "" {
			t.Fatal("revoked challenge accepted")
		}
	}
	clock.Advance(30 * time.Second)
	original := pending(first, provider.ID)
	unaffected := pending(second, other.ID)
	native, err := service.Login(ctx, app.LoginInput{
		Username: "owner", Password: ownerPassword, Origin: testOrigin, SourceIP: testSourceIP,
	})
	if err != nil {
		t.Fatal(err)
	}

	writer := store.Database().Writer()
	if _, err := writer.ExecContext(ctx, `CREATE TRIGGER fail_edit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'auth.oidc.provider.updated' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := update(false); err == nil {
		t.Fatal("audit failure did not prevent provider update")
	}
	if _, err := writer.ExecContext(ctx, "DROP TRIGGER fail_edit"); err != nil {
		t.Fatal(err)
	}
	verify(original, true)
	revoked := pending(first, provider.ID)
	if err := update(false); err != nil {
		t.Fatal(err)
	}
	if err := update(true); err != nil {
		t.Fatal(err)
	}
	clock.Advance(30 * time.Second)
	verify(revoked, false)
	verify(unaffected, true)
	clock.Advance(30 * time.Second)
	verify(native.ChallengeID, true)

	unlinked := pending(first, provider.ID)
	row, err := store.Auth().GetMFAChallengeByHash(ctx, auth.Digest(unlinked))
	if err != nil || row.OIDCIdentityID == "" {
		t.Fatalf("no identity binding: %v", err)
	}
	if _, err := writer.ExecContext(ctx, `CREATE TRIGGER fail_unlink BEFORE INSERT ON audit_events
		WHEN NEW.action = 'auth.oidc.unlinked' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlinkIdentity(ctx, owner, row.OIDCIdentityID); err == nil {
		t.Fatal("unlink succeeded despite audit failure")
	}
	if _, err := writer.ExecContext(ctx, "DROP TRIGGER fail_unlink"); err != nil {
		t.Fatal(err)
	}
	preserved, err := store.Auth().GetMFAChallengeByHash(ctx, auth.Digest(unlinked))
	if err != nil || preserved.OIDCIdentityID != row.OIDCIdentityID || preserved.ConsumedAt != nil {
		t.Fatalf("failed unlink changed pending challenge: %v", err)
	}
	if err := service.UnlinkIdentity(ctx, owner, row.OIDCIdentityID); err != nil {
		t.Fatal(err)
	}
	used, err := store.Auth().GetMFAChallengeByHash(ctx, auth.Digest(original))
	if err != nil || used.ConsumedAt == nil || used.OIDCIdentityID != "" {
		t.Fatalf("consumed challenge was lost or reset: %v", err)
	}
	link(first, provider.ID)
	clock.Advance(30 * time.Second)
	verify(unlinked, false)
	verify(pending(first, provider.ID), true)
	if _, err := service.Authenticate(ctx, session.SessionToken, testOrigin); err != nil {
		t.Fatalf("existing session lost: %v", err)
	}
}

func TestOIDCEnrollmentChallengeRevocation(t *testing.T) {
	ctx := context.Background()
	mock := newMockOIDC(t)
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) {
		cfg.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: mock.server.Client()}
	})
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, mock)
	settings := providerInput(provider)
	settings.AutoProvision, settings.TrustIDPMFA = true, false
	settings.Allowlist = []string{mock.issuer() + "|" + mock.subject}
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, settings); err != nil {
		t.Fatal(err)
	}
	state := mock.begin(t, service, provider.ID, "", nil)
	result, err := mock.complete(service, state)
	if err != nil || result.MFAPending == nil || result.MFAPending.NextStep != app.MFANextStepEnroll {
		t.Fatalf("missing enrollment: %v", err)
	}
	challenge := result.MFAPending
	path := store.Path()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	reopened, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path: path, BackupDirectory: filepath.Join(dir, "backups"), RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	again, err := authsvc.New(reopened, authsvc.Config{
		Clock: clock, SessionPolicy: domain.DefaultSessionPolicy(),
		OIDC: auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: mock.server.Client()},
	})
	if err != nil {
		t.Fatal(err)
	}
	row, err := reopened.Auth().GetMFAChallengeByHash(ctx, auth.Digest(challenge.ChallengeID))
	if err != nil || row.OIDCIdentityID == "" {
		t.Fatalf("enrollment binding lost on restart: %v", err)
	}
	mismatch := row
	mismatch.UserID = owner.User.ID
	mismatch.TokenHash = auth.Digest("unrelated-challenge")
	mismatch.ID = "d3802ebf-0f35-48e3-9ecf-a549c08d5d04"
	if err := reopened.Auth().InsertMFAChallenge(ctx, mismatch); err == nil {
		t.Fatal("accepted a challenge bound to another account's identity")
	}
	settings.DisplayName = "Renamed"
	if _, err := again.UpdateProvider(ctx, owner, provider.ID, settings); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Auth().GetMFAChallengeByHash(ctx, auth.Digest(challenge.ChallengeID)); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("rename kept enrollment challenge: %v", err)
	}
	state = mock.begin(t, again, provider.ID, "", nil)
	next, err := mock.complete(again, state)
	if err != nil || next.MFAPending == nil || next.MFAPending.NextStep != app.MFANextStepEnroll {
		t.Fatalf("fresh enrollment after rename: %v", err)
	}
	challenge = next.MFAPending
	settings.Enabled = false
	if _, err := again.UpdateProvider(ctx, owner, provider.ID, settings); err != nil {
		t.Fatal(err)
	}
	settings.Enabled = true
	if _, err := again.UpdateProvider(ctx, owner, provider.ID, settings); err != nil {
		t.Fatal(err)
	}
	code, err := auth.TOTPCode(challenge.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.CompleteEnrollment(ctx, app.CompleteEnrollmentInput{
		ChallengeID: challenge.ChallengeID, Binding: challenge.ChallengeID, Code: code, Origin: testOrigin,
	})
	if authErrorCode(t, err) != app.AuthCodeMFAInvalid || got.SessionToken != "" {
		t.Fatal("disabled provider allowed enrollment")
	}
	if _, err := reopened.Auth().GetTOTP(ctx, row.UserID); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("unexpected factor after denial: %v", err)
	}
}
