package authsvc_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
)

// mockOIDC is a real Authorization Code + PKCE provider: discovery document, RS256-signed ID
// Tokens, a JWKS endpoint and a token endpoint that checks the PKCE verifier. It lets the
// negative cases exercise the same code path as a real IdP without a network dependency.
type mockOIDC struct {
	t        *testing.T
	server   *httptest.Server
	key      *rsa.PrivateKey
	clientID string

	mu              sync.Mutex
	pausePath       string
	paused          chan struct{}
	resume          chan struct{}
	nonce           string
	challenge       string
	code            string
	subject         string
	email           string
	amr             []string
	exp             time.Time
	tamperIssuer    bool
	tamperAudience  bool
	tamperSignature bool
}

func newMockOIDC(t *testing.T) *mockOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate provider key: %v", err)
	}
	mock := &mockOIDC{
		t: t, key: key, clientID: "fleetops-test-client",
		code: "test-authorization-code", subject: "subject-1",
		email: "owner@example.com", amr: []string{"pwd", "mfa"},
		exp: time.Now().Add(time.Hour),
	}
	mock.server = httptest.NewServer(http.HandlerFunc(mock.handle))
	t.Cleanup(mock.server.Close)
	return mock
}

func (m *mockOIDC) issuer() string { return m.server.URL }

func (m *mockOIDC) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	if m.pausePath == r.URL.Path {
		m.pausePath = ""
		resume := m.resume
		close(m.paused)
		m.mu.Unlock()
		select {
		case <-resume:
		case <-r.Context().Done():
			return
		}
	} else {
		m.mu.Unlock()
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeTestJSON(w, map[string]any{
			"issuer":                                m.issuer(),
			"authorization_endpoint":                m.issuer() + "/authorize",
			"token_endpoint":                        m.issuer() + "/token",
			"jwks_uri":                              m.issuer() + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	case "/jwks":
		exponent := big.NewInt(int64(m.key.E)).Bytes()
		writeTestJSON(w, map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key",
			"n": base64.RawURLEncoding.EncodeToString(m.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(exponent),
		}}})
	case "/token":
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("code") != m.code {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != m.challenge {
			http.Error(w, "bad code_verifier", http.StatusBadRequest)
			return
		}
		token, err := m.idTokenLocked()
		if err != nil {
			http.Error(w, "signing failed", http.StatusInternalServerError)
			return
		}
		writeTestJSON(w, map[string]any{
			"access_token": "test-access-token", "token_type": "Bearer",
			"id_token": token, "expires_in": 3600,
		})
	default:
		http.NotFound(w, r)
	}
}

func writeTestJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (m *mockOIDC) idTokenLocked() (string, error) {
	issuer := m.issuer()
	audience := any(m.clientID)
	if m.tamperIssuer {
		issuer = "https://attacker.example"
	}
	if m.tamperAudience {
		audience = "another-client"
	}
	claims := map[string]any{
		"iss": issuer, "sub": m.subject, "aud": audience,
		"exp": m.exp.Unix(), "iat": time.Now().Add(-10 * time.Second).Unix(),
		"nonce": m.nonce, "email": m.email, "email_verified": m.email != "",
		"amr": m.amr,
	}
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": "test-key"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	hash := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, hash[:])
	if err != nil {
		return "", err
	}
	if m.tamperSignature {
		signature[0] ^= 0xff
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (m *mockOIDC) begin(t *testing.T, service *authsvc.Service, providerID, credential string, actx *app.AuthContext) string {
	t.Helper()
	authorization, err := service.BeginAuthorization(context.Background(), testOrigin, providerID,
		"", credential, testSourceIP, actx)
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	parsed, err := url.Parse(authorization.AuthorizationURL)
	if err != nil {
		t.Fatalf("parse authorization URL: %v", err)
	}
	query := parsed.Query()
	state := query.Get("state")
	if state == "" || query.Get("nonce") == "" || query.Get("code_challenge") == "" {
		t.Fatalf("authorization URL lacks state, nonce or PKCE challenge: %s", authorization.AuthorizationURL)
	}
	m.mu.Lock()
	m.nonce = query.Get("nonce")
	m.challenge = query.Get("code_challenge")
	m.mu.Unlock()
	return state
}

func (m *mockOIDC) complete(service *authsvc.Service, state string) (app.OIDCCallbackResult, error) {
	return service.CompleteAuthorization(context.Background(), testOrigin, m.code, state, testSourceIP)
}

func (m *mockOIDC) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tamperIssuer = false
	m.tamperAudience = false
	m.tamperSignature = false
	m.exp = time.Now().Add(time.Hour)
	m.amr = []string{"pwd", "mfa"}
}

func newOIDCService(t *testing.T) (*authsvc.Service, *mockOIDC, *fakeClock) {
	t.Helper()
	mock := newMockOIDC(t)
	service, _, clock := newServiceWithConfig(t, func(config *authsvc.Config) {
		config.OIDC = auth.OIDCClient{AllowInsecureHTTP: true, HTTPClient: mock.server.Client()}
		// The negative matrix intentionally makes many consecutive failures from one address;
		// this test is about OIDC verification, not the production backoff policy.
		config.Limiter = auth.NewLimiter(auth.LimitPolicy{
			Free: 1000, InitialBlock: time.Second, MaxBlock: time.Minute, Window: time.Hour, MaxEntries: 1000,
		}, time.Now)
	})
	return service, mock, clock
}

func createMockProvider(t *testing.T, service *authsvc.Service, owner app.AuthContext, mock *mockOIDC) app.OIDCProvider {
	t.Helper()
	secretPath := filepath.Join(t.TempDir(), "client-secret")
	if err := os.WriteFile(secretPath, []byte("test-client-secret"), 0o600); err != nil {
		t.Fatalf("write client secret: %v", err)
	}
	provider, err := service.CreateProvider(context.Background(), owner, app.OIDCProviderInput{
		Slug: "mock", DisplayName: "Mock IdP", Issuer: mock.issuer(),
		ClientID: mock.clientID, ClientSecretRef: secretPath,
		RedirectURI: "http://127.0.0.1/callback", Enabled: true, TrustIDPMFA: true,
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}
	return provider
}

func providerInput(provider app.OIDCProvider) app.OIDCProviderInput {
	return app.OIDCProviderInput{
		Slug: provider.Slug, DisplayName: provider.DisplayName, Issuer: provider.Issuer,
		ClientID: provider.ClientID, ClientSecretRef: provider.ClientSecretRef,
		Scopes: provider.Scopes, RedirectURI: provider.RedirectURI, Enabled: provider.Enabled,
		TrustIDPMFA: provider.TrustIDPMFA, AutoProvision: provider.AutoProvision,
		Allowlist: provider.Allowlist,
	}
}

func TestOIDCLinkLoginAndNegatives(t *testing.T) {
	service, mock, clock := newOIDCService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	provider := createMockProvider(t, service, ownerCtx, mock)

	// Explicit link: the account credential is re-entered immediately before the redirect.
	state := mock.begin(t, service, provider.ID, ownerPassword, &ownerCtx)
	linked, err := mock.complete(service, state)
	if err != nil {
		t.Fatalf("link callback: %v", err)
	}
	if !linked.Linked {
		t.Fatalf("link callback = %+v, want Linked", linked)
	}
	identities, err := service.ListLinkedIdentities(ctx, ownerCtx)
	if err != nil {
		t.Fatalf("ListLinkedIdentities: %v", err)
	}
	if len(identities) != 1 || identities[0].Issuer != mock.issuer() || identities[0].Subject != mock.subject {
		t.Fatalf("linked identities = %+v", identities)
	}

	// Login with a trusted MFA claim satisfies the local second factor.
	state = mock.begin(t, service, provider.ID, "", nil)
	login, err := mock.complete(service, state)
	if err != nil {
		t.Fatalf("OIDC login: %v", err)
	}
	if login.Session == nil {
		t.Fatalf("OIDC login = %+v, want a session", login)
	}
	if authenticated, err := service.Authenticate(ctx, login.Session.SessionToken, testOrigin); err != nil {
		t.Errorf("OIDC session is not usable: %v", err)
	} else if authenticated.Session.MFAMethod != "" || login.Session.Session.MFAMethod != "" {
		t.Error("provider MFA was recorded as a local verification")
	}
	// The state is single use.
	if _, err := mock.complete(service, state); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
		t.Errorf("a replayed OIDC state was accepted: %v", err)
	}

	// An untrusted provider still requires the local factor.
	untrusted := provider
	untrusted.TrustIDPMFA = false
	if _, err := service.UpdateProvider(ctx, ownerCtx, provider.ID, providerInput(untrusted)); err != nil {
		t.Fatalf("disable trusted IdP MFA: %v", err)
	}
	state = mock.begin(t, service, provider.ID, "", nil)
	pending, err := mock.complete(service, state)
	if err != nil {
		t.Fatalf("untrusted OIDC login: %v", err)
	}
	if pending.MFAPending == nil || pending.MFAPending.NextStep != app.MFANextStepVerify {
		t.Fatalf("untrusted OIDC login = %+v, want an MFA challenge", pending)
	}
	clock.Advance(30 * time.Second)
	code, _ := auth.TOTPCode(ownerSecret, auth.TOTPStep(clock.Now()))
	if local, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
		ChallengeID: pending.MFAPending.ChallengeID, Binding: pending.MFAPending.ChallengeID,
		Method: domain.MFAMethodTOTP, Code: code, Origin: testOrigin,
	}); err != nil {
		t.Errorf("local MFA after OIDC was rejected: %v", err)
	} else if local.Session.MFAMethod != domain.MFAMethodTOTP || !local.Session.MFAAt.Equal(clock.Now()) {
		t.Error("local TOTP verification after OIDC was not recorded")
	}

	// Negative cases. Each begins a fresh transaction.
	negatives := []struct {
		name   string
		mutate func()
	}{
		{"nonce", func() { mock.nonce = "wrong-nonce" }},
		{"pkce", func() { mock.challenge = "wrong-challenge" }},
		{"issuer", func() { mock.tamperIssuer = true }},
		{"audience", func() { mock.tamperAudience = true }},
		{"signature", func() { mock.tamperSignature = true }},
		{"expiry", func() { mock.exp = time.Now().Add(-time.Hour) }},
	}
	for _, testCase := range negatives {
		mock.reset()
		state := mock.begin(t, service, provider.ID, "", nil)
		mock.mu.Lock()
		testCase.mutate()
		mock.mu.Unlock()
		if _, err := mock.complete(service, state); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
			t.Errorf("%s negative case was not rejected as oidc_failed: %v", testCase.name, err)
		}
	}
	mock.reset()

	// A tampered state never finds a transaction.
	if _, err := mock.complete(service, "tampered-state"); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
		t.Errorf("tampered state was not rejected: %v", err)
	}

	// The redirect URI is part of the transaction and must still match the provider at callback
	// time. Changing the registered provider URI after authorization must fail the callback.
	mock.reset()
	state = mock.begin(t, service, provider.ID, "", nil)
	changedRedirect := provider
	changedRedirect.RedirectURI = "https://attacker.example/callback"
	if _, err := service.UpdateProvider(ctx, ownerCtx, provider.ID, providerInput(changedRedirect)); err != nil {
		t.Fatalf("change provider redirect URI: %v", err)
	}
	if _, err := mock.complete(service, state); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
		t.Errorf("a changed redirect URI was not rejected: %v", err)
	}
}

func TestOIDCNeverLinksByEmailAndProvisionsOnlyFromAllowlist(t *testing.T) {
	service, mock, clock := newOIDCService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	provider := createMockProvider(t, service, ownerCtx, mock)

	created, err := service.CreateUser(ctx, ownerCtx, app.UserCreateInput{
		Username: "shared-email", DisplayName: "Shared Email", Email: "shared@example.com",
		Role: domain.RoleViewer,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	viewer := loginAndEnroll(t, service, clock, "shared-email", created.TemporaryPassword)

	mock.mu.Lock()
	mock.subject = "unknown-subject"
	mock.email = "shared@example.com"
	mock.mu.Unlock()
	state := mock.begin(t, service, provider.ID, "", nil)
	if _, err := mock.complete(service, state); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
		t.Fatalf("an unknown issuer+subject with a matching email was accepted: %v", err)
	}
	identities, err := service.ListLinkedIdentities(ctx, contextFor(viewer))
	if err != nil {
		t.Fatalf("ListLinkedIdentities: %v", err)
	}
	if len(identities) != 0 {
		t.Fatalf("a matching email linked %d identities; email must never link", len(identities))
	}

	// Explicit allowlist provisioning creates the lowest role, then requires local MFA enrollment.
	provisioned := provider
	provisioned.AutoProvision = true
	provisioned.Allowlist = []string{mock.issuer() + "|allowlisted-subject"}
	if _, err := service.UpdateProvider(ctx, ownerCtx, provider.ID, providerInput(provisioned)); err != nil {
		t.Fatalf("enable allowlist provisioning: %v", err)
	}
	mock.mu.Lock()
	mock.subject = "allowlisted-subject"
	// The allowlisted provisioned account has no local factor; the provider did not assert a
	// trusted MFA claim, so the callback must offer local enrollment rather than a session.
	mock.amr = []string{"pwd"}
	mock.mu.Unlock()
	state = mock.begin(t, service, provider.ID, "", nil)
	pending, err := mock.complete(service, state)
	if err != nil {
		t.Fatalf("allowlisted OIDC login: %v", err)
	}
	if pending.MFAPending == nil || pending.MFAPending.NextStep != app.MFANextStepEnroll {
		t.Fatalf("provisioned login = %+v, want first-factor enrollment", pending)
	}
	code, _ := auth.TOTPCode(pending.MFAPending.TOTPSecret, auth.TOTPStep(clock.Now()))
	session, err := service.CompleteEnrollment(ctx, app.CompleteEnrollmentInput{
		ChallengeID: pending.MFAPending.ChallengeID,
		Binding:     pending.MFAPending.ChallengeID,
		Code:        code,
		Origin:      testOrigin,
		SourceIP:    testSourceIP,
	})
	if err != nil {
		t.Fatalf("CompleteEnrollment after provisioning: %v", err)
	}
	if session.User.Role != domain.RoleViewer {
		t.Errorf("provisioned role = %q, want viewer", session.User.Role)
	}
	if !session.User.MFAEnrolled {
		t.Error("the provisioned account did not finish MFA enrollment")
	}
	if session.Session.MFAMethod != domain.MFAMethodTOTP || !session.Session.MFAAt.Equal(clock.Now()) {
		t.Error("initial enrollment did not record the verified TOTP method and instant")
	}
}

func TestOIDCDisabledOrUnavailableDoesNotAffectNativeLogin(t *testing.T) {
	service, mock, clock := newOIDCService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	provider := createMockProvider(t, service, ownerCtx, mock)

	disabled := provider
	disabled.Enabled = false
	if _, err := service.UpdateProvider(ctx, ownerCtx, provider.ID, providerInput(disabled)); err != nil {
		t.Fatalf("disable provider: %v", err)
	}
	if _, err := service.BeginAuthorization(ctx, testOrigin, provider.ID, "", "", testSourceIP, nil); authErrorCode(t, err) != app.AuthCodeNotFound {
		t.Errorf("a disabled provider still started a flow: %v", err)
	}

	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	unavailable, err := service.CreateProvider(ctx, ownerCtx, app.OIDCProviderInput{
		Slug: "unavailable", DisplayName: "Unavailable", Issuer: closedURL,
		ClientID: "client", ClientSecretRef: filepath.Join(t.TempDir(), "missing"),
		RedirectURI: "http://127.0.0.1/callback", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create unavailable provider: %v", err)
	}
	if _, err := service.BeginAuthorization(ctx, testOrigin, unavailable.ID, "", "", testSourceIP, nil); authErrorCode(t, err) != app.AuthCodeOIDCFailed {
		t.Errorf("an unreachable provider did not fail with oidc_failed: %v", err)
	}

	// Native authentication is unaffected by either provider state.
	clock.Advance(30 * time.Second)
	session := loginWithTOTP(t, service, clock, ownerSecret)
	if _, err := service.Authenticate(ctx, session.SessionToken, testOrigin); err != nil {
		t.Errorf("native login after provider failures: %v", err)
	}
}

func TestOIDCProviderTestAndDeletionGuards(t *testing.T) {
	service, mock, clock := newOIDCService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)
	provider := createMockProvider(t, service, ownerCtx, mock)

	result, err := service.TestProvider(ctx, ownerCtx, provider.ID)
	if err != nil {
		t.Fatalf("TestProvider: %v", err)
	}
	if !result.OK {
		t.Fatalf("TestProvider = %+v, want OK", result)
	}
	if err := service.DeleteProvider(ctx, ownerCtx, provider.ID); err != nil {
		t.Fatalf("DeleteProvider before linking: %v", err)
	}
	if _, err := service.ListProviders(ctx, ownerCtx); err != nil {
		t.Fatalf("ListProviders: %v", err)
	}
	if _, err := os.Stat(provider.ClientSecretRef); err != nil {
		t.Fatalf("secret reference disappeared: %v", err)
	}
}

func TestOIDCTrustedFirstEnrollment(t *testing.T) {
	service, mock, clock := newOIDCService(t)
	ctx := context.Background()
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	provider := createMockProvider(t, service, owner, mock)
	provider.AutoProvision = true
	provider.Allowlist = []string{mock.issuer() + "|" + mock.subject}
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, providerInput(provider)); err != nil {
		t.Fatal(err)
	}
	signIn := func() app.OIDCCallbackResult {
		t.Helper()
		result, err := mock.complete(service, mock.begin(t, service, provider.ID, "", nil))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	start := func() *app.LoginResult {
		t.Helper()
		result := signIn()
		if result.Session != nil || result.MFAPending == nil || result.MFAPending.NextStep != app.MFANextStepEnroll {
			t.Fatal("trusted MFA bypassed first enrollment")
		}
		return result.MFAPending
	}
	first, second := start(), start()
	if first.ChallengeID == second.ChallengeID || first.TOTPSecret == second.TOTPSecret {
		t.Fatal("expected independent first-login challenges")
	}
	finish := func(p *app.LoginResult) (app.SessionResult, error) {
		t.Helper()
		code, err := auth.TOTPCode(p.TOTPSecret, auth.TOTPStep(clock.Now()))
		if err != nil {
			t.Fatal(err)
		}
		return service.CompleteEnrollment(ctx, app.CompleteEnrollmentInput{
			ChallengeID: p.ChallengeID, Binding: p.ChallengeID, Code: code, Origin: testOrigin,
		})
	}
	enrolled, err := finish(second)
	if err != nil || enrolled.User.Role != domain.RoleViewer || !enrolled.User.MFAEnrolled ||
		len(enrolled.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("expected enrolled viewer with recovery codes, err = %v", err)
	}
	for _, pending := range []*app.LoginResult{first, second} {
		got, err := finish(pending)
		if authErrorCode(t, err) != app.AuthCodeMFAInvalid || got.SessionToken != "" || len(got.RecoveryCodes) != 0 {
			t.Fatal("stale enrollment issued credentials")
		}
	}
	if result := signIn(); result.Session == nil || result.Session.User.ID != enrolled.User.ID {
		t.Fatal("trusted sign-in failed after enrollment")
	}

	// Require local verification to prove both original credentials survived.
	provider.TrustIDPMFA = false
	if _, err := service.UpdateProvider(ctx, owner, provider.ID, providerInput(provider)); err != nil {
		t.Fatal(err)
	}
	clock.Advance(30 * time.Second)
	code, err := auth.TOTPCode(second.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	for method, value := range map[domain.MFAMethod]string{
		domain.MFAMethodTOTP:         code,
		domain.MFAMethodRecoveryCode: enrolled.RecoveryCodes[0],
	} {
		p := signIn().MFAPending
		if p == nil || p.NextStep != app.MFANextStepVerify {
			t.Fatal("expected local verification")
		}
		session, err := service.VerifyMFA(ctx, app.VerifyMFAInput{
			ChallengeID: p.ChallengeID, Binding: p.ChallengeID, Origin: testOrigin, Method: method, Code: value,
		})
		if err != nil || session.User.ID != enrolled.User.ID {
			t.Fatalf("original %s failed after stale enrollment attempt: %v", method, err)
		}
	}
}
