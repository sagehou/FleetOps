package authsvc_test

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	testOrigin    = "https://fleetops.test"
	testSourceIP  = "203.0.113.10"
	ownerPassword = "owner-test-credential"
	newPassword   = "owner-new-credential"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}
}

func (c *fakeClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

func newService(t *testing.T) (*authsvc.Service, *sqlitestore.Store, *fakeClock) {
	t.Helper()
	return newServiceWithConfig(t, nil)
}

func newServiceWithConfig(t *testing.T, configure func(*authsvc.Config)) (*authsvc.Service, *sqlitestore.Store, *fakeClock) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "fleetops.db"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		_ = store.Close()
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	clock := newFakeClock()
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := tasks.New(tasks.Config{Store: store, Clock: clock, AuditTx: audit, Tx: store, ReadTx: store})
	if err != nil {
		t.Fatal(err)
	}
	config := authsvc.Config{
		SessionPolicy: domain.DefaultSessionPolicy(),
		Clock:         clock,
		Hasher:        auth.PasswordHasher{Memory: 64, Time: 1, Threads: 1, KeyLen: 16, SaltLen: 8},
		Logger:        slog.New(slog.DiscardHandler),
	}
	config.RevokeUserTasksTx = engine.RevokeUserTasksTx
	config.ChangeGrantsTx = engine.ChangeGrantsTx
	if configure != nil {
		configure(&config)
	}
	service, err := authsvc.New(store, config)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return service, store, clock
}

func authErrorCode(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	authErr, ok := app.AsAuthError(err)
	if !ok {
		t.Fatalf("error %v is not an AuthError", err)
	}
	return authErr.Code
}

func setupOwner(t *testing.T, service *authsvc.Service, clock *fakeClock) (app.SetupCompleteResult, string) {
	t.Helper()
	complete, secret, _ := setupOwnerAtStep(t, service, clock)
	return complete, secret
}

// setupOwnerAtStep also returns the TOTP step consumed by setup. It advances the clock by one
// window afterwards, so a normal login uses the next code, exactly as an operator would.
func setupOwnerAtStep(t *testing.T, service *authsvc.Service, clock *fakeClock) (app.SetupCompleteResult, string, int64) {
	t.Helper()
	ctx := context.Background()
	token, err := service.RotateSetupToken(ctx)
	if err != nil {
		t.Fatalf("RotateSetupToken: %v", err)
	}
	begin, err := service.Begin(ctx, app.SetupBeginInput{
		SetupToken:  token,
		Username:    "owner",
		DisplayName: "Owner",
		Password:    ownerPassword,
		Origin:      testOrigin,
		SourceIP:    testSourceIP,
		UserAgent:   "authsvc-test",
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	step := auth.TOTPStep(clock.Now())
	code, err := auth.TOTPCode(begin.TOTPSecret, step)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	complete, err := service.Complete(ctx, app.SetupCompleteInput{
		SetupID:   begin.SetupID,
		Binding:   begin.SetupID,
		Code:      code,
		Origin:    testOrigin,
		SourceIP:  testSourceIP,
		UserAgent: "authsvc-test",
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	clock.Advance(30 * time.Second)
	return complete, begin.TOTPSecret, step
}

func loginWithTOTP(t *testing.T, service *authsvc.Service, clock *fakeClock, secret string) app.SessionResult {
	t.Helper()
	ctx := context.Background()
	login, err := service.Login(ctx, app.LoginInput{
		Username: "owner", Password: ownerPassword, Origin: testOrigin,
		SourceIP: testSourceIP, UserAgent: "authsvc-test",
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if login.NextStep != app.MFANextStepVerify {
		t.Fatalf("next step = %q, want mfa_verify", login.NextStep)
	}
	code, err := auth.TOTPCode(secret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	result, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: login.ChallengeID,
		Binding:     login.ChallengeID,
		Method:      domain.MFAMethodTOTP,
		Code:        code,
		Origin:      testOrigin,
		SourceIP:    testSourceIP,
		UserAgent:   "authsvc-test",
	})
	if err != nil {
		t.Fatalf("VerifyMFA: %v", err)
	}
	return result
}

func loginAndEnroll(t *testing.T, service *authsvc.Service, clock *fakeClock, username, credential string) app.SessionResult {
	t.Helper()
	ctx := context.Background()
	login, err := service.Login(ctx, app.LoginInput{
		Username: username, Password: credential, Origin: testOrigin,
		SourceIP: testSourceIP, UserAgent: "authsvc-test",
	})
	if err != nil {
		t.Fatalf("Login(%s): %v", username, err)
	}
	if login.NextStep != app.MFANextStepEnroll || login.TOTPSecret == "" {
		t.Fatalf("next step = %q, want mfa_enroll with a secret", login.NextStep)
	}
	code, err := auth.TOTPCode(login.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	result, err := service.CompleteEnrollment(ctx, app.CompleteEnrollmentInput{
		ChallengeID: login.ChallengeID,
		Binding:     login.ChallengeID,
		Code:        code,
		Origin:      testOrigin,
		SourceIP:    testSourceIP,
		UserAgent:   "authsvc-test",
	})
	if err != nil {
		t.Fatalf("CompleteEnrollment: %v", err)
	}
	return result
}

func contextFor(session app.SessionResult) app.AuthContext {
	return app.AuthContext{User: session.User, Session: session.Session}
}

func createUser(t *testing.T, service *authsvc.Service, clock *fakeClock, actor app.AuthContext, username string, role domain.Role) (app.CreatedUser, app.SessionResult) {
	t.Helper()
	created, err := service.CreateUser(context.Background(), actor, app.UserCreateInput{
		Username: username, DisplayName: username, Role: role,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	session := loginAndEnroll(t, service, clock, username, created.TemporaryPassword)
	return created, session
}
