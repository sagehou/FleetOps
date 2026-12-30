package authsvc_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// A single provider edit must fence both pending stages, even when token
// exchange is in flight. The native flow belongs to the very same user.
func TestOIDCTwoStageRevocation(t *testing.T) {
	t.Run("commit", func(t *testing.T) { checkTwoStageRevocation(t, false) })
	t.Run("audit-rollback", func(t *testing.T) { checkTwoStageRevocation(t, true) })
}

func checkTwoStageRevocation(t *testing.T, rollback bool) {
	t.Helper()
	ctx := context.Background()
	mock := newMockOIDC(t)
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) {
		cfg.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: mock.server.Client()}
	})
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, mock)
	settings := providerInput(provider)
	settings.TrustIDPMFA = false
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, settings); err != nil {
		t.Fatal(err)
	}
	link := mock.begin(t, service, provider.ID, ownerPassword, &owner)
	if result, err := mock.complete(service, link); err != nil || !result.Linked {
		t.Fatalf("link: %v", err)
	}
	native, err := service.Login(ctx, app.LoginInput{
		Username: "owner", Password: ownerPassword, Origin: testOrigin, SourceIP: testSourceIP,
	})
	if err != nil || native.NextStep != app.MFANextStepVerify {
		t.Fatalf("native challenge: %v", err)
	}
	pending, err := mock.complete(service, mock.begin(t, service, provider.ID, "", nil))
	if err != nil || pending.MFAPending == nil || pending.Session != nil {
		t.Fatalf("OIDC challenge: %v", err)
	}
	first := pending.MFAPending.ChallengeID
	type counts struct{ sessions, logins, edits int }
	read := func() counts {
		t.Helper()
		var c counts
		err := store.Database().Reader().QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM sessions),
			(SELECT count(*) FROM audit_events WHERE action IN (?, ?)),
			(SELECT count(*) FROM audit_events WHERE action = ?)`,
			domain.AuditActionLoginSucceeded, domain.AuditActionOIDCLoginSucceeded,
			domain.AuditActionOIDCProviderUpdated).Scan(&c.sessions, &c.logins, &c.edits)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	want := read()
	state := mock.begin(t, service, provider.ID, "", nil)
	wait, release := mock.pauseNext(t, "/token")
	type callback struct {
		result app.OIDCCallbackResult
		err    error
	}
	done := make(chan callback, 1)
	go func() {
		result, err := mock.complete(service, state)
		done <- callback{result, err}
	}()
	wait()
	checkPending := func(present bool) {
		t.Helper()
		transaction, txErr := store.Auth().GetOIDCTransaction(ctx, auth.Digest(state))
		challenge, mfaErr := store.Auth().GetMFAChallengeByHash(ctx, auth.Digest(first))
		if present {
			if txErr != nil || transaction.ConsumedAt != nil || mfaErr != nil ||
				challenge.ConsumedAt != nil || challenge.OIDCIdentityID == "" {
				t.Fatalf("missing pending state or challenge: %v %v", txErr, mfaErr)
			}
		} else if !errors.Is(txErr, persistence.ErrNotFound) || !errors.Is(mfaErr, persistence.ErrNotFound) {
			t.Fatalf("provider edit left pending state or challenge: %v %v", txErr, mfaErr)
		}
	}
	checkPending(true)
	if rollback {
		if _, err := store.Database().Writer().ExecContext(ctx, `CREATE TRIGGER reject_edit BEFORE INSERT ON audit_events
			WHEN NEW.action = 'auth.oidc.provider.updated' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
			t.Fatal(err)
		}
	}
	// Leave the provider enabled so a disabled flag cannot mask a missing revocation.
	settings.DisplayName = "Renamed provider"
	_, err = service.UpdateProvider(ctx, owner, provider.ID, settings)
	if (err != nil) != rollback {
		t.Fatalf("unexpected edit outcome: %v", err)
	}
	if !rollback {
		want.edits++
	}
	checkPending(rollback)
	release()
	got := <-done
	if rollback {
		if got.err != nil || got.result.MFAPending == nil || got.result.Session != nil {
			t.Fatalf("rollback lost the pending callback: %v", got.err)
		}
	} else if authErrorCode(t, got.err) != app.AuthCodeOIDCFailed || got.result.MFAPending != nil || got.result.Session != nil {
		t.Fatal("revoked callback continued")
	}
	if _, err := mock.complete(service, state); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
		t.Fatal("callback replay accepted")
	}
	if got := read(); got != want {
		t.Fatalf("callback counts %+v, want %+v", got, want)
	}
	verify := func(id string, allowed bool) {
		t.Helper()
		clock.Advance(30 * time.Second)
		code, err := auth.TOTPCode(secret, auth.TOTPStep(clock.Now()))
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
			ChallengeID: id, Binding: id, Method: domain.MFAMethodTOTP, Code: code, Origin: testOrigin,
		})
		if allowed {
			if err != nil || result.SessionToken == "" || result.Session.MFAMethod != domain.MFAMethodTOTP {
				t.Fatalf("valid challenge failed: %v", err)
			}
			want.sessions++
			want.logins++
		} else if authErrorCode(t, err) != app.AuthCodeMFAInvalid || result.SessionToken != "" {
			t.Fatal("invalid challenge issued a session")
		}
		if got := read(); got != want {
			t.Fatalf("verification counts %+v, want %+v", got, want)
		}
	}
	verify(first, rollback)
	if rollback {
		verify(got.result.MFAPending.ChallengeID, true)
	}
	verify(native.ChallengeID, true)
	verify(first, false)
}
