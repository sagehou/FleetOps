package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	testOrigin    = "http://fleetops.test"
	testServerURL = "http://fleetops.test"
	ownerPassword = "owner-test-credential"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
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

func newTestServer(t *testing.T, options ...func(*httpapi.Config)) (*httpapi.Server, *authsvc.Service, *fakeClock) {
	t.Helper()
	return newHTTPFixture(t, func(config *httpapi.Config, _ *sqlitestore.Store) {
		for _, apply := range options {
			apply(config)
		}
	})
}

func newHTTPFixture(t *testing.T, configure func(*httpapi.Config, *sqlitestore.Store)) (*httpapi.Server, *authsvc.Service, *fakeClock) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            filepath.Join(dir, "fleetops.db"),
		BackupDirectory: filepath.Join(dir, "backups"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		_ = store.Close()
		t.Fatalf("migrate: %v", err)
	}
	clock := &fakeClock{now: time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)}
	service, err := authsvc.New(store, authsvc.Config{
		SessionPolicy: domain.DefaultSessionPolicy(),
		Clock:         clock,
		Hasher:        auth.PasswordHasher{Memory: 64, Time: 1, Threads: 1, KeyLen: 16, SaltLen: 8},
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("new service: %v", err)
	}
	config := httpapi.Config{
		PublicOrigin:  testOrigin,
		SecureCookies: false,
		Logger:        slog.New(slog.DiscardHandler),
	}
	configure(&config, store)
	server, err := httpapi.New(service, service, service, config)
	if err != nil {
		_ = store.Close()
		t.Fatalf("new http server: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return server, service, clock
}

type httpResult struct {
	status  int
	body    []byte
	headers http.Header
	cookies []*http.Cookie
}

func (r httpResult) cookie(name string) *http.Cookie {
	for _, cookie := range r.cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func doRequest(t *testing.T, server *httpapi.Server, method, path string, payload any,
	cookies map[string]string, origin, csrf string) httpResult {
	t.Helper()
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		body = bytes.NewReader(encoded)
	}
	request := httptest.NewRequest(method, testServerURL+path, body)
	request.Host = "fleetops.test"
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	for name, value := range cookies {
		request.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	result := recorder.Result()
	data, err := io.ReadAll(result.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return httpResult{status: result.StatusCode, body: data, headers: result.Header, cookies: result.Cookies()}
}

func decodeResponse[T any](t *testing.T, result httpResult) T {
	t.Helper()
	if result.status >= 300 {
		t.Fatalf("unexpected status %d: %s", result.status, result.body)
	}
	var value T
	if err := json.Unmarshal(result.body, &value); err != nil {
		t.Fatalf("decode response %q: %v", result.body, err)
	}
	return value
}

func problemCode(t *testing.T, result httpResult) string {
	t.Helper()
	var body generated.Problem
	if err := json.Unmarshal(result.body, &body); err != nil {
		t.Fatalf("decode problem %q: %v", result.body, err)
	}
	return string(body.Code)
}

type ownerHTTPState struct {
	sessionCookie string
	csrf          string
}

func setupOwnerHTTP(t *testing.T, server *httpapi.Server, service *authsvc.Service, clock *fakeClock) ownerHTTPState {
	t.Helper()
	return setupOwnerHTTPWithMethod(t, server, service, clock, generated.MFAMethodTOTP)
}

func setupOwnerHTTPWithMethod(t *testing.T, server *httpapi.Server, service *authsvc.Service,
	clock *fakeClock, method generated.MFAMethod) ownerHTTPState {
	t.Helper()
	ctx := context.Background()
	token, err := service.RotateSetupToken(ctx)
	if err != nil {
		t.Fatalf("RotateSetupToken: %v", err)
	}
	beginResult := doRequest(t, server, http.MethodPost, "/api/v1/auth/setup/begin", generated.SetupBeginRequest{
		SetupToken: token, Username: "owner", DisplayName: "Owner", Password: ownerPassword,
	}, nil, testOrigin, "")
	if beginResult.status != http.StatusOK {
		t.Fatalf("setup begin = %d: %s", beginResult.status, beginResult.body)
	}
	begin := decodeResponse[generated.SetupBeginResult](t, beginResult)
	setupCookie := beginResult.cookie("fleetops_setup")
	if setupCookie == nil || !setupCookie.HttpOnly || setupCookie.Path != "/api/v1/auth/setup" {
		t.Fatalf("setup cookie = %+v, want an HttpOnly scoped cookie", setupCookie)
	}
	code, err := auth.TOTPCode(begin.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	completeResult := doRequest(t, server, http.MethodPost, "/api/v1/auth/setup/complete", generated.SetupCompleteRequest{
		SetupID: begin.SetupID, TOTPCode: code,
	}, map[string]string{"fleetops_setup": setupCookie.Value}, testOrigin, "")
	if completeResult.status != http.StatusOK {
		t.Fatalf("setup complete = %d: %s", completeResult.status, completeResult.body)
	}
	complete := decodeResponse[generated.SetupCompleteResult](t, completeResult)
	// Setup consumed this step; a login immediately afterwards must use the next code.
	clock.Advance(30 * time.Second)
	loginCode, err := auth.TOTPCode(begin.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatalf("login TOTPCode: %v", err)
	}

	if method == generated.MFAMethodRecoveryCode {
		if len(complete.RecoveryCodes) == 0 {
			t.Fatal("setup issued no recovery codes")
		}
		loginCode = complete.RecoveryCodes[0]
	}
	loginResult := doRequest(t, server, http.MethodPost, "/api/v1/auth/login", generated.LoginRequest{
		Username: stringPointer("owner"), Password: ownerPassword,
	}, nil, testOrigin, "")
	if loginResult.status != http.StatusOK {
		t.Fatalf("login = %d: %s", loginResult.status, loginResult.body)
	}
	login := decodeResponse[generated.LoginResult](t, loginResult)
	mfaCookie := loginResult.cookie("fleetops_mfa")
	if mfaCookie == nil || !mfaCookie.HttpOnly || mfaCookie.Path != "/api/v1/auth/mfa" {
		t.Fatalf("MFA cookie = %+v, want an HttpOnly scoped cookie", mfaCookie)
	}
	verifyResult := doRequest(t, server, http.MethodPost, "/api/v1/auth/mfa/verify", generated.MFAVerifyRequest{
		ChallengeID: login.ChallengeID, Method: method, Code: loginCode,
	}, map[string]string{"fleetops_mfa": mfaCookie.Value}, testOrigin, "")
	if verifyResult.status != http.StatusOK {
		t.Fatalf("MFA verify = %d: %s", verifyResult.status, verifyResult.body)
	}
	sessionCookie := verifyResult.cookie("fleetops_session")
	if sessionCookie == nil {
		t.Fatal("MFA verify did not set a session cookie")
	}
	if !sessionCookie.HttpOnly || sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteLaxMode || sessionCookie.Path != "/" {
		t.Fatalf("session cookie = %+v, want HttpOnly, non-Secure in this test, SameSite=Lax, Path=/", sessionCookie)
	}
	session := decodeResponse[generated.AuthSession](t, verifyResult)
	return ownerHTTPState{
		sessionCookie: sessionCookie.Value,
		csrf:          session.CsrfToken,
	}
}

func TestHTTPAuthFlowAndCookieFlags(t *testing.T) {
	server, service, clock := newTestServer(t)
	status := doRequest(t, server, http.MethodGet, "/api/v1/auth/setup/status", nil, nil, "", "")
	if status.status != http.StatusOK {
		t.Fatalf("setup status = %d: %s", status.status, status.body)
	}
	initial := decodeResponse[generated.SetupStatus](t, status)
	if !initial.SetupRequired || initial.Initialized {
		t.Fatalf("initial status = %+v", initial)
	}
	if status.headers.Get("X-Request-Id") == "" {
		t.Error("response has no X-Request-Id header")
	}

	owner := setupOwnerHTTP(t, server, service, clock)
	status = doRequest(t, server, http.MethodGet, "/api/v1/auth/setup/status", nil, nil, "", "")
	after := decodeResponse[generated.SetupStatus](t, status)
	if after.SetupRequired || !after.Initialized {
		t.Fatalf("status after setup = %+v", after)
	}

	sessionResult := doRequest(t, server, http.MethodGet, "/api/v1/auth/session", nil,
		map[string]string{"fleetops_session": owner.sessionCookie}, "", "")
	if sessionResult.status != http.StatusOK {
		t.Fatalf("session = %d: %s", sessionResult.status, sessionResult.body)
	}
	current := decodeResponse[generated.AuthSession](t, sessionResult)
	if current.User.Role != generated.UserRoleOwner || current.CsrfToken == "" {
		t.Fatalf("session = %+v", current)
	}

	withoutCSRF := doRequest(t, server, http.MethodPost, "/api/v1/auth/logout", nil,
		map[string]string{"fleetops_session": owner.sessionCookie}, testOrigin, "")
	if withoutCSRF.status != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d, want 403", withoutCSRF.status)
	}
	logout := doRequest(t, server, http.MethodPost, "/api/v1/auth/logout", nil,
		map[string]string{"fleetops_session": owner.sessionCookie}, testOrigin, owner.csrf)
	if logout.status != http.StatusNoContent {
		t.Fatalf("logout = %d: %s", logout.status, logout.body)
	}
	afterLogout := doRequest(t, server, http.MethodGet, "/api/v1/auth/session", nil,
		map[string]string{"fleetops_session": owner.sessionCookie}, "", "")
	if afterLogout.status != http.StatusUnauthorized {
		t.Fatalf("session after logout = %d, want 401", afterLogout.status)
	}
	if afterLogout.headers.Get("Content-Type") != "application/problem+json" {
		t.Errorf("problem content type = %q", afterLogout.headers.Get("Content-Type"))
	}
}

func TestHTTPCSRFOriginIdempotencyAndAuthz(t *testing.T) {
	server, service, clock := newTestServer(t)
	owner := setupOwnerHTTP(t, server, service, clock)
	createBody := generated.UserCreate{Username: "viewer", DisplayName: "Viewer", Role: generated.UserRoleViewer}
	ownerCookies := map[string]string{"fleetops_session": owner.sessionCookie}

	noCSRF := doRequest(t, server, http.MethodPost, "/api/v1/users", createBody, ownerCookies, testOrigin, "")
	if noCSRF.status != http.StatusForbidden {
		t.Fatalf("create without CSRF = %d", noCSRF.status)
	}
	badOrigin := doRequest(t, server, http.MethodPost, "/api/v1/users", createBody, ownerCookies,
		"https://evil.test", owner.csrf)
	if badOrigin.status != http.StatusForbidden {
		t.Fatalf("create from another origin = %d", badOrigin.status)
	}
	missingKey := doRequest(t, server, http.MethodPost, "/api/v1/users", createBody, ownerCookies, testOrigin, owner.csrf)
	if missingKey.status != http.StatusBadRequest || problemCode(t, missingKey) != "idempotency_key_required" {
		t.Fatalf("missing idempotency key = %d %s", missingKey.status, missingKey.body)
	}

	created := doRequestWithKey(t, server, http.MethodPost, "/api/v1/users", createBody, ownerCookies, testOrigin, owner.csrf, "create-viewer")
	if created.status != http.StatusCreated {
		t.Fatalf("create viewer = %d: %s", created.status, created.body)
	}
	createdUser := decodeResponse[generated.UserCreated](t, created)
	if createdUser.TemporaryPassword == nil || *createdUser.TemporaryPassword == "" {
		t.Fatal("a generated temporary credential was not returned once")
	}

	viewerLogin := doRequest(t, server, http.MethodPost, "/api/v1/auth/login", generated.LoginRequest{
		Username: stringPointer("viewer"), Password: *createdUser.TemporaryPassword,
	}, nil, testOrigin, "")
	if viewerLogin.status != http.StatusOK {
		t.Fatalf("viewer login = %d: %s", viewerLogin.status, viewerLogin.body)
	}
	login := decodeResponse[generated.LoginResult](t, viewerLogin)
	if login.NextStep != generated.MFANextStepMFAEnroll || login.TOTPSecret == nil {
		t.Fatalf("viewer login = %+v, want enrollment", login)
	}
	mfaCookie := viewerLogin.cookie("fleetops_mfa")
	viewerCode, err := auth.TOTPCode(*login.TOTPSecret, auth.TOTPStep(clock.Now()))
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	enrolled := doRequest(t, server, http.MethodPost, "/api/v1/auth/mfa/enroll/complete", generated.MFAEnrollCompleteRequest{
		ChallengeID: login.ChallengeID, Code: viewerCode,
	}, map[string]string{"fleetops_mfa": mfaCookie.Value}, testOrigin, "")
	if enrolled.status != http.StatusOK {
		t.Fatalf("viewer enrollment = %d: %s", enrolled.status, enrolled.body)
	}
	enrollment := decodeResponse[generated.MFAEnrollCompleteResult](t, enrolled)
	viewerCookie := enrolled.cookie("fleetops_session")
	if viewerCookie == nil {
		t.Fatal("viewer enrollment did not set a session")
	}
	viewerCookies := map[string]string{"fleetops_session": viewerCookie.Value}
	scopePath := "/api/v1/users/" + string(createdUser.User.ID) + "/scopes"
	read := doRequest(t, server, http.MethodGet, scopePath, nil, viewerCookies, testOrigin, "")
	assertGrantProblem(t, read, http.StatusForbidden, app.AuthCodePermissionDenied)
	write := doRequestWithKey(t, server, http.MethodPatch, scopePath, generated.UserScopesPatch{
		ExpectedVersion: 1, Scopes: []generated.ResourceScope{},
	}, viewerCookies, testOrigin, enrollment.Session.CsrfToken, "viewer-scope-edit")
	assertGrantProblem(t, write, http.StatusForbidden, app.AuthCodePermissionDenied)
	denied := doRequestWithKey(t, server, http.MethodPost, "/api/v1/users",
		generated.UserCreate{Username: "forbidden", DisplayName: "Forbidden", Role: generated.UserRoleViewer},
		map[string]string{"fleetops_session": viewerCookie.Value}, testOrigin, enrollment.Session.CsrfToken, "viewer-create")
	if denied.status != http.StatusForbidden || problemCode(t, denied) != "permission_denied" {
		t.Fatalf("viewer create = %d %s, want permission_denied", denied.status, denied.body)
	}
}

func doRequestWithKey(t *testing.T, server *httpapi.Server, method, path string, payload any,
	cookies map[string]string, origin, csrf, key string) httpResult {
	t.Helper()
	// doRequest sets the JSON and CSRF headers; the idempotency header is added by wrapping the
	// request in a recorder here so the helper stays simple.
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		body = bytes.NewReader(encoded)
	}
	request := httptest.NewRequest(method, testServerURL+path, body)
	request.Host = "fleetops.test"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Idempotency-Key", key)
	for name, value := range cookies {
		request.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	result := recorder.Result()
	data, _ := io.ReadAll(result.Body)
	return httpResult{status: result.StatusCode, body: data, headers: result.Header, cookies: result.Cookies()}
}

func TestHTTPProblemDoesNotDistinguishUnknownAccount(t *testing.T) {
	server, service, clock := newTestServer(t)
	setupOwnerHTTP(t, server, service, clock)

	unknown := doRequest(t, server, http.MethodPost, "/api/v1/auth/login", generated.LoginRequest{
		Username: stringPointer("ghost"), Password: "wrong-credential-value",
	}, nil, testOrigin, "")
	wrong := doRequest(t, server, http.MethodPost, "/api/v1/auth/login", generated.LoginRequest{
		Username: stringPointer("owner"), Password: "wrong-credential-value",
	}, nil, testOrigin, "")
	if unknown.status != http.StatusUnauthorized || wrong.status != http.StatusUnauthorized {
		t.Fatalf("statuses = %d/%d, want 401/401", unknown.status, wrong.status)
	}
	if problemCode(t, unknown) != "unauthenticated" || problemCode(t, wrong) != "unauthenticated" {
		t.Fatalf("codes = %s/%s", problemCode(t, unknown), problemCode(t, wrong))
	}
	var unknownProblem, wrongProblem generated.Problem
	_ = json.Unmarshal(unknown.body, &unknownProblem)
	_ = json.Unmarshal(wrong.body, &wrongProblem)
	if unknownProblem.Detail == nil || wrongProblem.Detail == nil || *unknownProblem.Detail != *wrongProblem.Detail {
		t.Fatalf("details differ: %v vs %v", unknownProblem.Detail, wrongProblem.Detail)
	}
	if bytes.Contains(wrong.body, []byte("a-completely-wrong-credential")) {
		t.Error("the problem body reflected the submitted credential")
	}
	if unknown.headers.Get("Content-Type") != "application/problem+json" {
		t.Errorf("content type = %q", unknown.headers.Get("Content-Type"))
	}
}

func TestHTTPRootAndUnknownAPI(t *testing.T) {
	server, _, _ := newTestServer(t)
	root := doRequest(t, server, http.MethodGet, "/", nil, nil, "", "")
	if root.status != http.StatusOK || !bytes.Contains(root.body, []byte("FleetOps")) {
		t.Fatalf("root = %d %s", root.status, root.body)
	}
	missing := doRequest(t, server, http.MethodGet, "/api/v1/does-not-exist", nil, nil, "", "")
	if missing.status != http.StatusNotFound || problemCode(t, missing) != "not_found" {
		t.Fatalf("unknown API = %d %s", missing.status, missing.body)
	}
}

func stringPointer(value string) *string { return &value }
