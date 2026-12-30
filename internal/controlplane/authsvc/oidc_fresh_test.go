package authsvc_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestOIDCLoginDoesNotRefreshMFA(t *testing.T) {
	service, mock, clock := newOIDCService(t)
	ctx := context.Background()
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, mock)
	state := mock.begin(t, service, provider.ID, ownerPassword, &owner)
	if linked, err := mock.complete(service, state); err != nil || !linked.Linked {
		t.Fatalf("link: %v", err)
	}
	state = mock.begin(t, service, provider.ID, "", nil)
	login, err := mock.complete(service, state)
	if err != nil || login.Session == nil {
		t.Fatalf("trusted login: %v", err)
	}
	check := func(result app.SessionResult) app.AuthContext {
		t.Helper()
		active, err := service.Authenticate(ctx, result.SessionToken, testOrigin)
		if err != nil || active.User.ID != owner.User.ID {
			t.Fatalf("authenticate: %v", err)
		}
		for _, session := range []domain.Session{result.Session, active.Session} {
			if session.MFAMethod != "" || !session.MFAAt.IsZero() {
				t.Fatal("callback or rotation minted MFA evidence")
			}
		}
		if _, err := service.UpdateProvider(ctx, active, provider.ID, providerInput(provider)); authErrorCode(t, err) != app.AuthCodeStepUpRequired {
			t.Fatal("provider update did not require fresh MFA")
		}
		if _, err := service.RegenerateRecoveryCodes(ctx, active); authErrorCode(t, err) != app.AuthCodeStepUpRequired {
			t.Fatal("recovery code rotation did not require fresh MFA")
		}
		return active
	}
	active := check(*login.Session)
	for _, method := range []domain.MFAMethod{"", "unknown"} {
		legacy := active
		legacy.Session.MFAMethod = method
		legacy.Session.MFAAt = clock.Now()
		if err := app.RequireFreshMFA(legacy, clock.Now()); authErrorCode(t, err) != app.AuthCodeStepUpRequired {
			t.Fatal("timestamp without a known method was accepted")
		}
	}
	rotated, err := service.ChangePassword(ctx, active, ownerPassword, newPassword)
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	check(rotated)
}
