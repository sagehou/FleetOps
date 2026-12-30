package authsvc_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Exercise the persisted authentication context across the candidate branches.
func TestProfileSessionRehearsal(t *testing.T) {
	ctx := context.Background()
	service, store, clock := newService(t)
	_, secret := setupOwner(t, service, clock)
	session := func(token string) app.AuthContext {
		t.Helper()
		current, err := service.Authenticate(ctx, token, testOrigin)
		if err != nil {
			t.Fatal(err)
		}
		return current
	}
	first := loginWithTOTP(t, service, clock, secret)
	clock.Advance(30 * time.Second)
	second := loginWithTOTP(t, service, clock, secret)
	before := session(first.SessionToken)
	other := session(second.SessionToken)
	if before.Session.ID == other.Session.ID || !before.Session.MFAAt.Before(other.Session.MFAAt) {
		t.Fatal("expected independent sessions with different MFA times")
	}
	clock.Advance(35 * time.Second)
	locale := "zh-CN"
	patch := domain.PreferencePatch{Locale: &locale}
	if _, err := service.UpdatePreferences(ctx, before.Actor(domain.TransportWeb), patch); err != nil {
		t.Fatal(err)
	}
	for _, login := range []app.SessionResult{first, second} {
		current := session(login.SessionToken)
		if current.Session.MFAMethod != domain.MFAMethodTOTP || !current.Session.MFAAt.Equal(login.Session.MFAAt) {
			t.Fatal("preference write changed session authentication evidence")
		}
		actor := current.Actor(domain.TransportWeb)
		actor.AcceptedLocales = []string{"en-US"}
		if got, err := service.ResolveLocale(ctx, actor); err != nil || got != locale {
			t.Fatalf("account locale across sessions = %q, %v", got, err)
		}
	}

	owner := session(second.SessionToken)
	_, operator := createUser(t, service, clock, owner, "profile-operator", domain.RoleOperator)
	stale := session(operator.SessionToken).Actor(domain.TransportWeb)
	if _, err := service.UpdatePreferences(ctx, stale, patch); err != nil {
		t.Fatal(err)
	}
	disabled := domain.UserStatusDisabled
	if _, err := service.UpdateUser(ctx, owner, operator.User.ID, app.UserPatchInput{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authenticate(ctx, operator.SessionToken, testOrigin); authErrorCode(t, err) != app.AuthCodeSessionExpired {
		t.Fatal("disabled session still valid")
	}
	if _, err := service.GetProfile(ctx, stale); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Fatal("stale actor could read")
	}
	reset := "auto"
	if _, err := service.UpdatePreferences(ctx, stale, domain.PreferencePatch{Locale: &reset}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Fatal("stale actor could write")
	}
	saved, err := store.Repositories().Profiles().GetPreferences(ctx, operator.User.ID)
	if err != nil || saved.Locale.String() != locale {
		t.Fatalf("denied write changed stored preference: %v", err)
	}
}
