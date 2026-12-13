package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

type stubCredentialService struct {
	listResult   []domain.AgentCredential
	createResult app.CredentialIssued
	rotateResult app.CredentialIssued
	revokeResult domain.AgentCredential
	tokenResult  app.OAuthAccessToken
	err          error
	issuer       string
	clientID     string
	clientSecret string
}

func (s *stubCredentialService) ListCredentials(context.Context, app.Actor, domain.AgentIdentityID) ([]domain.AgentCredential, error) {
	return s.listResult, s.err
}

func (s *stubCredentialService) CreateCredential(context.Context, app.Actor, app.CredentialCreateInput) (app.CredentialIssued, error) {
	return s.createResult, s.err
}

func (s *stubCredentialService) RotateCredential(context.Context, app.Actor, domain.AgentIdentityID, domain.CredentialID) (app.CredentialIssued, error) {
	return s.rotateResult, s.err
}

func (s *stubCredentialService) RevokeCredential(context.Context, app.Actor, domain.AgentIdentityID, domain.CredentialID, string) (domain.AgentCredential, error) {
	return s.revokeResult, s.err
}

func (s *stubCredentialService) IssueClientCredentialsToken(_ context.Context, issuer, clientID, secret string) (app.OAuthAccessToken, error) {
	s.issuer, s.clientID, s.clientSecret = issuer, clientID, secret
	return s.tokenResult, s.err
}

func (s *stubCredentialService) RotateClientSecret(_ context.Context, issuer, clientID, secret string) (app.CredentialIssued, error) {
	s.issuer, s.clientID, s.clientSecret = issuer, clientID, secret
	return s.rotateResult, s.err
}

func TestParseOAuthTokenRequestAcceptsFormAndBasic(t *testing.T) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", "fleetops")
	form.Set("client_id", "fmcid_form")
	form.Set("client_secret", "fmcs_form")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	issuer, clientID, secret, grant, err := parseOAuthTokenRequest(httptest.NewRecorder(), request)
	if err != nil {
		t.Fatalf("form parse: %v", err)
	}
	if issuer != "fleetops" || clientID != "fmcid_form" || secret != "fmcs_form" || grant != "client_credentials" {
		t.Fatalf("form values = %q %q %q %q", issuer, clientID, secret, grant)
	}

	basic := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader("grant_type=client_credentials&issuer=fleetops"))
	basic.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basic.SetBasicAuth("fmcid_basic", "fmcs_basic")
	issuer, clientID, secret, grant, err = parseOAuthTokenRequest(httptest.NewRecorder(), basic)
	if err != nil {
		t.Fatalf("basic parse: %v", err)
	}
	if issuer != "fleetops" || clientID != "fmcid_basic" || secret != "fmcs_basic" || grant != "client_credentials" {
		t.Fatalf("basic values = %q %q %q %q", issuer, clientID, secret, grant)
	}
}

func TestParseOAuthTokenRequestRejectsConflictingDuplicates(t *testing.T) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", "fleetops")
	form.Set("client_id", "fmcid_form")
	form.Set("client_secret", "fmcs_form")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth("fmcid_basic", "fmcs_form")
	if _, _, _, _, err := parseOAuthTokenRequest(httptest.NewRecorder(), request); err == nil {
		t.Fatal("conflicting client ids were accepted")
	}
}

func TestParseOAuthTokenRequestRejectsUnsupportedMediaType(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader("grant_type=client_credentials"))
	request.Header.Set("Content-Type", "text/plain")
	_, _, _, _, err := parseOAuthTokenRequest(httptest.NewRecorder(), request)
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeUnsupportedMediaType {
		t.Fatalf("error = %v, want unsupported_media_type", err)
	}
}

func TestOAuthTokenHandlerWritesNoStoreAndNeverEchoesTheSecret(t *testing.T) {
	service := &stubCredentialService{tokenResult: app.OAuthAccessToken{
		AccessToken: "fmo_issued-token", TokenType: "Bearer", ExpiresIn: 1800,
	}}
	server := &Server{cfg: Config{Credentials: service, MaxBodyBytes: 8 * 1024}}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", "fleetops")
	form.Set("client_id", "fmcid_client")
	form.Set("client_secret", "fmcs_presented-secret")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	server.handleOAuthToken(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("cache headers = %v", recorder.Header())
	}
	var response struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if response.AccessToken != "fmo_issued-token" || response.TokenType != "Bearer" || response.ExpiresIn != 1800 {
		t.Fatalf("token response = %+v", response)
	}
	if service.issuer != "fleetops" || service.clientID != "fmcid_client" || service.clientSecret != "fmcs_presented-secret" {
		t.Fatalf("service received %q/%q/%q", service.issuer, service.clientID, service.clientSecret)
	}
}

func TestOAuthTokenHandlerRejectsInvalidClientWithoutEcho(t *testing.T) {
	secret := "fmcs_presented-secret"
	service := &stubCredentialService{err: app.NewAuthError(app.AuthCodeInvalidClient, "the client credentials are not valid")}
	server := &Server{cfg: Config{Credentials: service, MaxBodyBytes: 8 * 1024}}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", "fleetops")
	form.Set("client_id", "fmcid_client")
	form.Set("client_secret", secret)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	server.handleOAuthToken(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if !strings.Contains(recorder.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("WWW-Authenticate = %q", recorder.Header().Get("WWW-Authenticate"))
	}
	if strings.Contains(recorder.Body.String(), secret) {
		t.Fatal("the response echoed the client secret")
	}
}

func TestAPICredentialDoesNotExposeAStoredSecret(t *testing.T) {
	record := domain.AgentCredential{
		ID:        "11111111-1111-4111-8111-111111111111",
		AgentID:   "22222222-2222-4222-8222-222222222222",
		Kind:      domain.CredentialKindStaticToken,
		Name:      "automation",
		Status:    domain.CredentialStatusActive,
		CreatedBy: "33333333-3333-4333-8333-333333333333",
		CreatedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		Secrets: []domain.CredentialSecret{{
			Hash:        strings.Repeat("a", 64),
			Fingerprint: "aaaaaaaaaaaaaaaa",
			Purpose:     domain.CredentialSecretPurposeStaticToken,
			CreatedAt:   time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		}},
	}
	encoded, err := json.Marshal(apiCredential(record))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(encoded), strings.Repeat("a", 64)) {
		t.Fatal("the API response contains the stored hash")
	}
	if strings.Contains(string(encoded), "fms_") {
		t.Fatal("the API response contains a secret-shaped value")
	}
}

func TestOAuthRotateHandlerReturnsTheNewSecretOnce(t *testing.T) {
	service := &stubCredentialService{rotateResult: app.CredentialIssued{
		Credential: domain.AgentCredential{
			ID: "11111111-1111-4111-8111-111111111111", AgentID: "22222222-2222-4222-8222-222222222222",
			Kind: domain.CredentialKindOAuthClient, Name: "client", Status: domain.CredentialStatusActive,
			ClientID: "fmcid_client", Issuer: "fleetops", CreatedBy: "33333333-3333-4333-8333-333333333333",
			CreatedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
			UpdatedAt: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		},
		Secret: "fmcs_rotated", ClientID: "fmcid_client",
	}}
	server := &Server{cfg: Config{Credentials: service, MaxBodyBytes: 8 * 1024}}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", "fleetops")
	form.Set("client_id", "fmcid_client")
	form.Set("client_secret", "fmcs_old")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/oauth/rotate", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	server.handleOAuthRotate(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("cache headers = %v", recorder.Header())
	}
	if !strings.Contains(recorder.Body.String(), `"secret":"fmcs_rotated"`) {
		t.Fatalf("response = %s", recorder.Body.String())
	}
	if service.issuer != "fleetops" || service.clientID != "fmcid_client" || service.clientSecret != "fmcs_old" {
		t.Fatalf("service received %q/%q/%q", service.issuer, service.clientID, service.clientSecret)
	}
}
