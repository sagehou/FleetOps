package authsvc_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestPasswordRotationPreservesSessionMFA(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	complete, secret := setupOwner(t, service, clock)
	login, err := service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	verified := clock.Now()
	first, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodRecoveryCode, Code: complete.RecoveryCodes[0], Origin: testOrigin,
	})
	if err != nil {
		t.Fatalf("verify recovery code: %v", err)
	}
	checkEvidence := func(session domain.Session) {
		t.Helper()
		if session.MFAMethod != domain.MFAMethodRecoveryCode || !session.MFAAt.Equal(verified) {
			t.Fatalf("method = %q, verified at %v, want original recovery verification at %v",
				session.MFAMethod, session.MFAAt, verified)
		}
	}
	checkEvidence(first.Session)
	if err := app.RequireFreshMFA(contextFor(first), clock.Now()); err != nil {
		t.Fatalf("fresh recovery code: %v", err)
	}
	clock.Advance(6 * time.Minute)
	second := loginWithTOTP(t, service, clock, secret)
	if err := app.RequireFreshMFA(contextFor(second), clock.Now()); err != nil {
		t.Fatalf("fresh TOTP: %v", err)
	}
	actx, err := service.Authenticate(ctx, first.SessionToken, testOrigin)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	checkEvidence(actx.Session)
	// The second session and the mutable projection both carry newer evidence.
	// A password change can inherit only the original persisted verification.
	actx.Session.MFAAt = second.Session.MFAAt
	actx.Session.MFAMethod = second.Session.MFAMethod
	rotated, err := service.ChangePassword(ctx, actx, ownerPassword, newPassword)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	checkEvidence(rotated.Session)
	for _, prior := range []app.SessionResult{first, second} {
		if _, err := service.Authenticate(ctx, prior.SessionToken, testOrigin); authErrorCode(t, err) != app.AuthCodeSessionExpired {
			t.Fatal("a prior session survived the password change")
		}
	}
	active, err := service.Authenticate(ctx, rotated.SessionToken, testOrigin)
	if err != nil {
		t.Fatalf("authenticate rotated session: %v", err)
	}
	checkEvidence(active.Session)
	if err := app.RequireFreshMFA(active, clock.Now()); authErrorCode(t, err) != app.AuthCodeStepUpRequired {
		t.Fatal("changing a password refreshed stale evidence")
	}
	current, err := service.CurrentSession(ctx, active)
	if err != nil {
		t.Fatalf("current session: %v", err)
	}
	checkEvidence(current.Session)
	sessions, err := store.Auth().ListSessions(ctx, first.User.ID)
	if err != nil || len(sessions) != 1 || sessions[0].ID != rotated.Session.ID {
		t.Fatalf("remaining sessions = %d, want only the replacement: %v", len(sessions), err)
	}
	checkEvidence(sessions[0].Domain())
}

func TestPasswordRotationRejectsInvalidSession(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	_, secret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, secret)
	_, viewer := createUser(t, service, clock, contextFor(owner), "rotation-viewer", domain.RoleViewer)
	before, err := store.Auth().GetCredential(ctx, owner.User.ID)
	if err != nil {
		t.Fatalf("read credential: %v", err)
	}
	reject := func(actx app.AuthContext) {
		t.Helper()
		result, err := service.ChangePassword(ctx, actx, ownerPassword, newPassword)
		if authErrorCode(t, err) != app.AuthCodeUnauthenticated || result.SessionToken != "" {
			t.Fatal("invalid session was allowed to rotate credentials")
		}
		after, err := store.Auth().GetCredential(ctx, owner.User.ID)
		if err != nil || before.Hash != after.Hash {
			t.Fatalf("credential changed after refusal: %v", err)
		}
	}
	wrong := contextFor(owner)
	wrong.Session.ID = viewer.Session.ID
	reject(wrong)
	if err := service.Logout(ctx, contextFor(owner)); err != nil {
		t.Fatalf("logout: %v", err)
	}
	reject(contextFor(owner))
	clock.Advance(30 * time.Second)
	expired := loginWithTOTP(t, service, clock, secret)
	clock.Advance(16 * time.Minute)
	reject(contextFor(expired))
	rows, err := store.Auth().ListSessions(ctx, owner.User.ID)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	for _, row := range rows {
		if row.Domain().Active(clock.Now()) {
			t.Fatal("a refused rotation left a usable session")
		}
	}
}

func TestConcurrentPasswordRotationCommitsOnce(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	_, secret := setupOwner(t, service, clock)
	first := loginWithTOTP(t, service, clock, secret)
	clock.Advance(30 * time.Second)
	second := loginWithTOTP(t, service, clock, secret)
	type outcome struct {
		session app.SessionResult
		err     error
	}
	results := make(chan outcome, 2)
	start := make(chan struct{})
	for _, login := range []app.SessionResult{first, second} {
		go func() {
			<-start
			result, err := service.ChangePassword(ctx, contextFor(login), ownerPassword, newPassword)
			results <- outcome{result, err}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || loser.err == nil || loser.session.SessionToken != "" {
		t.Fatalf("want one rotation and one refusal, got %v and %v", winner.err, loser.err)
	}
	if authErrorCode(t, loser.err) != app.AuthCodeUnauthenticated {
		t.Fatalf("concurrent refusal: %v", loser.err)
	}
	rows, err := store.Auth().ListSessions(ctx, first.User.ID)
	if err != nil || len(rows) != 1 || rows[0].ID != winner.session.Session.ID {
		t.Fatalf("remaining sessions = %d, want only the winner: %v", len(rows), err)
	}
	if _, err := service.Authenticate(ctx, winner.session.SessionToken, testOrigin); err != nil {
		t.Fatalf("replacement session is unusable: %v", err)
	}
}
