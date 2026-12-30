package authsvc_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestConcurrentFirstEnrollmentAndReset(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	created, err := service.CreateUser(ctx, owner, app.UserCreateInput{
		Username: "first-login", DisplayName: "First Login", Role: domain.RoleViewer,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := func() app.CompleteEnrollmentInput {
		t.Helper()
		login, err := service.Login(ctx, app.LoginInput{
			Username: created.User.Username, Password: created.TemporaryPassword, Origin: testOrigin,
		})
		if err != nil || login.NextStep != app.MFANextStepEnroll {
			t.Fatalf("expected enrollment: %v", err)
		}
		code, err := auth.TOTPCode(login.TOTPSecret, auth.TOTPStep(clock.Now()))
		if err != nil {
			t.Fatal(err)
		}
		return app.CompleteEnrollmentInput{
			ChallengeID: login.ChallengeID, Binding: login.ChallengeID, Code: code, Origin: testOrigin,
		}
	}
	inputs := []app.CompleteEnrollmentInput{start(), start(), start()}
	gate := make(chan struct{})
	results := make(chan error, 2)
	for _, input := range inputs[:2] {
		go func() {
			<-gate
			_, err := service.CompleteEnrollment(ctx, input)
			results <- err
		}()
	}
	close(gate)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || authErrorCode(t, second) != app.AuthCodeMFAInvalid {
		t.Fatal("expected one successful enrollment and one rejection")
	}
	assertDeleted := func(id string) {
		t.Helper()
		_, err := store.Auth().GetMFAChallengeByHash(ctx, auth.Digest(id))
		if !errors.Is(err, persistence.ErrNotFound) {
			t.Fatal("pending challenge survived a factor change")
		}
	}
	assertDeleted(inputs[2].ChallengeID)
	pending, err := service.Login(ctx, app.LoginInput{
		Username: created.User.Username, Password: created.TemporaryPassword, Origin: testOrigin,
	})
	if err != nil || pending.NextStep != app.MFANextStepVerify {
		t.Fatalf("expected verification: %v", err)
	}
	if _, err := service.ResetUserCredentials(ctx, owner, created.User.ID, newPassword, "lost factor"); err != nil {
		t.Fatal(err)
	}
	assertDeleted(pending.ChallengeID)
	for _, input := range inputs {
		if _, err := service.CompleteEnrollment(ctx, input); authErrorCode(t, err) != app.AuthCodeMFAInvalid {
			t.Fatal("reset revived a first-login challenge")
		}
	}
	loginAndEnroll(t, service, clock, created.User.Username, newPassword)
}
