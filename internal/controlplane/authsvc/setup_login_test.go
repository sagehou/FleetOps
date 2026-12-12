package authsvc_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestSetupLifecycleAndSession(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()

	status, err := service.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !status.SetupRequired || status.Initialized {
		t.Fatalf("initial status = %+v, want setup required", status)
	}

	_, err = service.Begin(ctx, app.SetupBeginInput{
		SetupToken: "not-the-setup-token",
		Username:   "owner",
		Password:   ownerPassword,
		Origin:     testOrigin,
		SourceIP:   testSourceIP,
	})
	if code := authErrorCode(t, err); code != app.AuthCodeUnauthenticated {
		t.Fatalf("wrong setup token code = %q, want unauthenticated", code)
	}

	complete, secret := setupOwner(t, service, clock)
	if complete.User.Role != domain.RoleOwner {
		t.Errorf("first user role = %q, want owner", complete.User.Role)
	}
	if !complete.User.MFAEnrolled {
		t.Error("the first owner must have a confirmed second factor")
	}
	if len(complete.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Errorf("recovery codes = %d, want %d", len(complete.RecoveryCodes), auth.RecoveryCodeCount)
	}

	status, err = service.Status(ctx)
	if err != nil || status.SetupRequired || !status.Initialized {
		t.Fatalf("status after setup = %+v, %v", status, err)
	}
	_, err = service.Begin(ctx, app.SetupBeginInput{
		SetupToken: "anything", Username: "another", Password: ownerPassword, Origin: testOrigin,
	})
	if code := authErrorCode(t, err); code != app.AuthCodeSetupClosed {
		t.Fatalf("setup after completion code = %q, want setup_closed", code)
	}

	session := loginWithTOTP(t, service, clock, "owner", ownerPassword, secret)
	actx, err := service.Authenticate(ctx, session.SessionToken, testOrigin)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if actx.User.ID != complete.User.ID {
		t.Errorf("authenticated user = %q, want %q", actx.User.ID, complete.User.ID)
	}
	if _, err := service.Authenticate(ctx, session.SessionToken, "https://other.test"); authErrorCode(t, err) != app.AuthCodeSessionExpired {
		t.Errorf("authenticate from another origin did not fail as session_expired: %v", err)
	}
	csrf := service.CSRFToken(ctx, actx)
	if err := service.CheckCSRF(ctx, actx, csrf); err != nil {
		t.Errorf("CheckCSRF(valid) = %v", err)
	}
	if err := service.CheckCSRF(ctx, actx, csrf+"x"); err == nil {
		t.Error("CheckCSRF accepted a modified token")
	}
	views, err := service.ListSessions(ctx, actx)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(views) != 1 || !views[0].Current {
		t.Errorf("sessions = %+v, want one current session", views)
	}
	if err := service.Logout(ctx, actx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := service.Authenticate(ctx, session.SessionToken, testOrigin); authErrorCode(t, err) != app.AuthCodeSessionExpired {
		t.Errorf("a logged-out session still authenticated: %v", err)
	}
}

func TestSetupConcurrentCompletionCreatesOneOwner(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	token, err := service.RotateSetupToken(ctx)
	if err != nil {
		t.Fatalf("RotateSetupToken: %v", err)
	}
	begin, err := service.Begin(ctx, app.SetupBeginInput{
		SetupToken: token, Username: "owner", Password: ownerPassword,
		Origin: testOrigin, SourceIP: testSourceIP,
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	code, err := auth.TOTPCode(begin.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	var (
		wait      sync.WaitGroup
		successes atomic.Int32
		errors    = make(chan error, 2)
	)
	for attempt := 0; attempt < 2; attempt++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := service.Complete(ctx, app.SetupCompleteInput{
				SetupID: begin.SetupID, Binding: begin.SetupID, Code: code,
				Origin: testOrigin, SourceIP: testSourceIP,
			})
			if err == nil {
				successes.Add(1)
				return
			}
			errors <- err
		}()
	}
	wait.Wait()
	close(errors)
	if successes.Load() != 1 {
		t.Fatalf("successful completions = %d, want exactly 1 (errors %v)", successes.Load(), errors)
	}
	accounts, err := store.Users().ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(accounts) != 1 {
		t.Fatalf("accounts = %d, want exactly one first owner", len(accounts))
	}
}

func TestMFAReplayRecoveryAndChallengeBinding(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	complete, secret := setupOwner(t, service, clock)

	login, err := service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	code, _ := auth.TOTPCode(secret, auth.TOTPStep(clock.Now()))
	if _, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodTOTP, Code: code, Origin: testOrigin,
	}); err != nil {
		t.Fatalf("first MFA verification: %v", err)
	}

	login, err = service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("second Login: %v", err)
	}
	if _, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodTOTP, Code: code, Origin: testOrigin,
	}); authErrorCode(t, err) != app.AuthCodeMFAInvalid {
		t.Fatalf("a replayed TOTP step was accepted: %v", err)
	}

	clock.Advance(30 * time.Second)
	login, err = service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("third Login: %v", err)
	}
	nextCode, _ := auth.TOTPCode(secret, auth.TOTPStep(clock.Now()))
	session, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodTOTP, Code: nextCode, Origin: testOrigin,
	})
	if err != nil {
		t.Fatalf("VerifyMFA after advancing the clock: %v", err)
	}
	if _, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodTOTP, Code: nextCode, Origin: testOrigin,
	}); authErrorCode(t, err) != app.AuthCodeMFAInvalid {
		t.Fatalf("a consumed challenge was accepted: %v", err)
	}

	if err := service.Logout(ctx, contextFor(session)); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	login, err = service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("recovery Login: %v", err)
	}
	if _, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodRecoveryCode, Code: complete.RecoveryCodes[0], Origin: testOrigin,
	}); err != nil {
		t.Fatalf("recovery code was rejected: %v", err)
	}
	login, err = service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("reuse Login: %v", err)
	}
	if _, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: login.ChallengeID,
		Method: domain.MFAMethodRecoveryCode, Code: complete.RecoveryCodes[0], Origin: testOrigin,
	}); authErrorCode(t, err) != app.AuthCodeMFAInvalid {
		t.Fatalf("a reused recovery code was accepted: %v", err)
	}

	login, err = service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin})
	if err != nil {
		t.Fatalf("binding Login: %v", err)
	}
	if _, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID, Binding: "another-browser",
		Method: domain.MFAMethodTOTP, Code: nextCode, Origin: testOrigin,
	}); authErrorCode(t, err) != app.AuthCodeUnauthenticated {
		t.Fatalf("a challenge from another browser was accepted: %v", err)
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, secret := setupOwner(t, service, clock)
	first := loginWithTOTP(t, service, clock, "owner", ownerPassword, secret)
	clock.Advance(30 * time.Second)
	second := loginWithTOTP(t, service, clock, "owner", ownerPassword, secret)

	rotated, err := service.ChangePassword(ctx, contextFor(first), ownerPassword, newPassword)
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	for name, token := range map[string]string{"first": first.SessionToken, "second": second.SessionToken} {
		if _, err := service.Authenticate(ctx, token, testOrigin); err == nil {
			t.Errorf("%s session survived a credential change", name)
		}
	}
	if _, err := service.Authenticate(ctx, rotated.SessionToken, testOrigin); err != nil {
		t.Errorf("the rotated session is not usable: %v", err)
	}
	if _, err := service.Login(ctx, app.LoginInput{Username: "owner", Password: ownerPassword, Origin: testOrigin}); err == nil {
		t.Error("the old credential still authenticates")
	}
	if _, err := service.Login(ctx, app.LoginInput{Username: "owner", Password: newPassword, Origin: testOrigin}); err != nil {
		t.Errorf("the new credential does not authenticate: %v", err)
	}
}

func TestSessionIdleExpiry(t *testing.T) {
	service, _, clock := newService(t)
	_, secret := setupOwner(t, service, clock)
	session := loginWithTOTP(t, service, clock, "owner", ownerPassword, secret)
	clock.Advance(16 * time.Minute) // the owner session idles at 15 minutes
	if _, err := service.Authenticate(context.Background(), session.SessionToken, testOrigin); authErrorCode(t, err) != app.AuthCodeSessionExpired {
		t.Fatalf("an idle-expired session authenticated: %v", err)
	}
}

func TestDisabledAccountCannotAuthenticate(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, "owner", ownerPassword, ownerSecret)
	created, operator, _ := createUser(t, service, clock, contextFor(owner), "operator", domain.RoleOperator)
	if _, err := service.Authenticate(ctx, operator.SessionToken, testOrigin); err != nil {
		t.Fatalf("operator session before disable: %v", err)
	}
	disabled := domain.UserStatusDisabled
	if _, err := service.UpdateUser(ctx, contextFor(owner), created.User.ID, app.UserPatchInput{Status: &disabled}); err != nil {
		t.Fatalf("UpdateUser(disable): %v", err)
	}
	if _, err := service.Authenticate(ctx, operator.SessionToken, testOrigin); err == nil {
		t.Error("a disabled account kept a usable session")
	}
	if _, err := service.Login(ctx, app.LoginInput{Username: "operator", Password: created.TemporaryPassword, Origin: testOrigin}); authErrorCode(t, err) != app.AuthCodeUnauthenticated {
		t.Errorf("a disabled account was told apart from a wrong credential: %v", err)
	}
}
