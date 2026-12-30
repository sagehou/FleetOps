package authsvc_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Pause one real HTTP request so the administrative write completes before
// discovery or the token exchange returns. No sleeps or wall-clock races.
func (m *mockOIDC) pauseNext(t *testing.T, path string) (func(), func()) {
	t.Helper()
	paused, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	m.mu.Lock()
	m.pausePath, m.paused, m.resume = path, paused, resume
	m.mu.Unlock()
	return func() {
		t.Helper()
		select {
		case <-paused:
		case <-time.After(10 * time.Second):
			t.Fatal("provider request did not reach pause point")
		}
	}, release
}

func TestOIDCPendingAuthorizationRevocation(t *testing.T) {
	ctx := context.Background()
	mock := newMockOIDC(t)
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) {
		cfg.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: mock.server.Client()}
		cfg.Limiter = auth.NewLimiter(auth.LimitPolicy{
			Free: 100, InitialBlock: time.Second, MaxBlock: time.Minute, Window: time.Hour, MaxEntries: 100,
		}, time.Now)
	})
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, mock)
	update := func(input app.OIDCProviderInput) {
		t.Helper()
		if _, err := service.UpdateProvider(ctx, owner, provider.ID, input); err != nil {
			t.Fatal(err)
		}
	}
	disabled := providerInput(provider)
	disabled.Enabled = false
	counts := func() [5]int {
		t.Helper()
		var c [5]int
		err := store.Database().Reader().QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM users), (SELECT count(*) FROM oidc_identities),
			(SELECT count(*) FROM sessions), (SELECT count(*) FROM mfa_challenges),
			(SELECT count(*) FROM audit_events WHERE action IN (?, ?))`,
			domain.AuditActionOIDCLinked, domain.AuditActionOIDCLoginSucceeded).Scan(&c[0], &c[1], &c[2], &c[3], &c[4])
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	denied := func(result app.OIDCCallbackResult, err error) {
		t.Helper()
		if authErrorCode(t, err) != app.AuthCodeOIDCFailed || result.Session != nil || result.Linked || result.MFAPending != nil {
			t.Fatal("stale callback returned an authorization result")
		}
	}
	revokeDuringExchange := func(state string, change func()) {
		t.Helper()
		before := counts()
		wait, release := mock.pauseNext(t, "/token")
		type response struct {
			result app.OIDCCallbackResult
			err    error
		}
		done := make(chan response, 1)
		go func() {
			result, err := mock.complete(service, state)
			done <- response{result, err}
		}()
		wait()
		change()
		release()
		got := <-done
		denied(got.result, got.err)
		denied(mock.complete(service, state))
		if counts() != before {
			t.Fatal("stale authorization changed user, identity, session, challenge or success audit counts")
		}
	}

	wait, release := mock.pauseNext(t, "/.well-known/openid-configuration")
	discovered := make(chan error, 1)
	go func() {
		_, err := service.BeginAuthorization(ctx, testOrigin, provider.ID, "", "", testSourceIP, nil)
		discovered <- err
	}()
	wait()
	update(disabled)
	release()
	if authErrorCode(t, <-discovered) != app.AuthCodeOIDCFailed {
		t.Fatal("disabled provider started a flow after discovery")
	}
	update(providerInput(provider))
	state := mock.begin(t, service, provider.ID, ownerPassword, &owner)
	revokeDuringExchange(state, func() {
		update(disabled)
		update(providerInput(provider))
	})

	provision := providerInput(provider)
	provision.AutoProvision = true
	provision.Allowlist = []string{mock.issuer() + "|" + mock.subject}
	update(provision)
	state = mock.begin(t, service, provider.ID, "", nil)
	revokeDuringExchange(state, func() { update(providerInput(provider)) })

	state = mock.begin(t, service, provider.ID, ownerPassword, &owner)
	if result, err := mock.complete(service, state); err != nil || !result.Linked {
		t.Fatalf("fresh link failed: %v", err)
	}
	state = mock.begin(t, service, provider.ID, "", nil)
	untrusted := providerInput(provider)
	untrusted.TrustIDPMFA = false
	revokeDuringExchange(state, func() { update(untrusted) })
	state = mock.begin(t, service, provider.ID, "", nil)
	if result, err := mock.complete(service, state); err != nil || result.Session != nil || result.MFAPending == nil {
		t.Fatalf("new flow did not require local MFA: %v", err)
	}
	update(providerInput(provider))
	state = mock.begin(t, service, provider.ID, "", nil)
	revokeDuringExchange(state, func() { clock.Advance(10 * time.Minute) })
	loginWithTOTP(t, service, clock, secret)
}

func TestOIDCPendingAuthorizationRollbackAndIsolation(t *testing.T) {
	ctx := context.Background()
	first, second := newMockOIDC(t), newMockOIDC(t)
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) {
		cfg.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: first.server.Client()}
	})
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, first)
	input := providerInput(provider)
	input.Slug, input.Issuer = "second", second.issuer()
	other, err := service.CreateProvider(ctx, owner, input)
	if err != nil {
		t.Fatal(err)
	}
	state := first.begin(t, service, provider.ID, ownerPassword, &owner)
	otherState := second.begin(t, service, other.ID, ownerPassword, &owner)
	writer := store.Database().Writer()
	if _, err := writer.ExecContext(ctx, `CREATE TRIGGER fail_provider_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'auth.oidc.provider.updated' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	disabled := providerInput(provider)
	disabled.Enabled = false
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, disabled); err == nil {
		t.Fatal("provider update succeeded despite audit failure")
	}
	if _, err := writer.ExecContext(ctx, "DROP TRIGGER fail_provider_audit"); err != nil {
		t.Fatal(err)
	}
	if result, err := first.complete(service, state); err != nil || !result.Linked {
		t.Fatalf("provider or pending state survived rollback incorrectly: %v", err)
	}
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, disabled); err != nil {
		t.Fatal(err)
	}
	if result, err := second.complete(service, otherState); err != nil || !result.Linked {
		t.Fatalf("another provider's link was invalidated: %v", err)
	}
	links, err := service.ListLinkedIdentities(ctx, owner)
	if err != nil || len(links) != 2 {
		t.Fatalf("linked identities were lost: %v", err)
	}
}
