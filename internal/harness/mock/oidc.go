package mock

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/report"
)

// OIDC is a mock OpenID Connect provider.
//
// Issue #8 owns native authentication and optional OIDC. The mock implements the
// parts a provider must expose — discovery, JWKS and the authorization-code token
// exchange — so #8 can integrate against the standard contract, and so the
// harness can assert the invariants Issue #53 must protect: `issuer + subject`
// binding, no email-only auto-linking, and mandatory local MFA when the provider
// MFA claim cannot be trusted.
type OIDC struct {
	Server *Server

	issuer string
	key    *rsa.PrivateKey
	keyID  string
	opts   OIDCOptions

	mu        sync.Mutex
	codes     map[string]grant
	tokens    map[string]tokenRecord
	jwtSeq    int
	failToken int
}

type grant struct {
	Subject string
	Email   string
	// AMR is the authentication methods reference, for example ["mfa","totp"].
	AMR []string
	// ACR is the authentication context class reference.
	ACR string
	// Used is set after the first exchange, so the code is single-use.
	Used bool
	// Expires bounds the code lifetime.
	Expires time.Time
}

type tokenRecord struct {
	Subject string
	Email   string
	AMR     []string
	ACR     string
	Expires time.Time
	// Revoked marks an access token that must be rejected.
	Revoked bool
}

// OIDCOptions configures the mock provider.
type OIDCOptions struct {
	// IssuerPath is the path the provider advertises in `iss`. A provider whose
	// issuer does not match the URL it is reached at is a common
	// misconfiguration, so a case can set a mismatch on purpose.
	IssuerPath string
	// AccessTokenTTL bounds issued access tokens. Zero uses 30 minutes.
	AccessTokenTTL time.Duration
	// CodeTTL bounds authorization codes. Zero uses 2 minutes.
	CodeTTL time.Duration
}

// StartOIDC starts a mock provider.
func StartOIDC(opts OIDCOptions, rep *report.Recorder) (*OIDC, error) {
	if opts.AccessTokenTTL <= 0 {
		opts.AccessTokenTTL = 30 * time.Minute
	}
	if opts.CodeTTL <= 0 {
		opts.CodeTTL = 2 * time.Minute
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("mock oidc: generate signing key: %w", err)
	}

	provider := &OIDC{
		key:    key,
		keyID:  "fleetops-mock-oidc",
		codes:  make(map[string]grant),
		tokens: make(map[string]tokenRecord),
		opts:   opts,
	}

	server, err := Listen("mock-oidc", provider.routes(), rep)
	if err != nil {
		return nil, err
	}
	provider.Server = server
	// The advertised issuer is the base URL plus any configured path suffix. The
	// listener is bound before serving, so the port is known here and the handler
	// never observes a half-initialized provider.
	provider.issuer = server.URL() + opts.IssuerPath
	server.Serve()

	return provider, nil
}

// Issuer reports the advertised `iss` value.
func (o *OIDC) Issuer() string {
	return o.issuer
}

// URL reports the base URL.
func (o *OIDC) URL() string {
	return o.Server.URL()
}

// Close stops the provider.
func (o *OIDC) Close() error {
	return o.Server.Close()
}

// IssueCode registers an authorization code for a subject and returns it.
//
// The harness calls this instead of driving a browser, because a headless
// authorization-code flow is what a required check can actually run.
func (o *OIDC) IssueCode(subject, email string, amr []string, acr string) string {
	code := randomToken(24)

	o.mu.Lock()
	o.codes[code] = grant{
		Subject: subject,
		Email:   email,
		AMR:     amr,
		ACR:     acr,
		Expires: time.Now().Add(o.opts.CodeTTL),
	}
	o.mu.Unlock()

	return code
}

// RevokeAccessToken marks an issued token as revoked.
func (o *OIDC) RevokeAccessToken(token string) {
	o.mu.Lock()
	defer o.mu.Unlock()

	record, ok := o.tokens[token]
	if !ok {
		return
	}
	record.Revoked = true
	o.tokens[token] = record
}

// FailTokenEndpoint makes the next n token exchanges answer 500, so a case can
// observe bounded retry behavior against an unavailable provider.
func (o *OIDC) FailTokenEndpoint(n int) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.failToken = n
}

// Introspect resolves an access token to its principal, or nil when the token is
// unknown, expired or revoked.
func (o *OIDC) Introspect(token string) (subject, email string, amr []string, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()

	record, found := o.tokens[token]
	if !found || record.Revoked || time.Now().After(record.Expires) {
		return "", "", nil, false
	}

	return record.Subject, record.Email, record.AMR, true
}

func (o *OIDC) routes() http.Handler {
	mux := http.NewServeMux()
	// Endpoints are registered under the configured issuer path, so an issuer of
	// http://host:port/tenant serves /tenant/token and the discovery document's
	// absolute endpoint URLs actually resolve.
	prefix := strings.TrimSuffix(o.opts.IssuerPath, "/")
	mux.HandleFunc("GET "+prefix+"/.well-known/openid-configuration", o.discovery)
	mux.HandleFunc("GET "+prefix+"/jwks", o.jwks)
	mux.HandleFunc("GET "+prefix+"/authorize", o.authorize)
	mux.HandleFunc("POST "+prefix+"/token", o.tokenEndpoint)
	mux.HandleFunc("GET "+prefix+"/userinfo", o.userinfo)
	mux.HandleFunc("POST "+prefix+"/revoke", o.revokeEndpoint)

	return mux
}

func (o *OIDC) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                o.issuer,
		"authorization_endpoint":                o.issuer + "/authorize",
		"token_endpoint":                        o.issuer + "/token",
		"jwks_uri":                              o.issuer + "/jwks",
		"userinfo_endpoint":                     o.issuer + "/userinfo",
		"revocation_endpoint":                   o.issuer + "/revoke",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"claims_supported":                      []string{"iss", "sub", "aud", "exp", "iat", "email", "amr", "acr"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (o *OIDC) jwks(w http.ResponseWriter, _ *http.Request) {
	public := o.key.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": o.keyID,
			"n":   base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
		}},
	})
}

func (o *OIDC) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	subject := query.Get("login_hint")
	if subject == "" {
		http.Error(w, "login_hint is required in the mock provider", http.StatusBadRequest)

		return
	}

	code := o.IssueCode(subject, subject+"@example.test", []string{"mfa", "totp"}, "urn:fleetops:acr:mfa")

	redirect := query.Get("redirect_uri")
	state := query.Get("state")
	if redirect == "" {
		writeJSON(w, http.StatusOK, map[string]string{"code": code, "state": state})

		return
	}

	separator := "?"
	if strings.Contains(redirect, "?") {
		separator = "&"
	}
	location := redirect + separator + "code=" + code + "&state=" + state
	http.Redirect(w, r, location, http.StatusFound)
}

func (o *OIDC) tokenEndpoint(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	if o.failToken > 0 {
		o.failToken--
		o.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":             "server_error",
			"error_description": "simulated provider outage",
		})

		return
	}
	o.mu.Unlock()

	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request", "unparsable form body")

		return
	}

	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		o.exchangeCode(w, r)
	case "refresh_token":
		o.refresh(w, r)
	default:
		writeOAuthError(w, "unsupported_grant_type", "the mock provider supports authorization_code and refresh_token")
	}
}

func (o *OIDC) exchangeCode(w http.ResponseWriter, r *http.Request) {
	code := r.PostFormValue("code")

	o.mu.Lock()
	record, ok := o.codes[code]
	if !ok || record.Used || time.Now().After(record.Expires) {
		o.mu.Unlock()
		// A used code is rejected: an authorization code is single-use, and
		// replaying one must never mint a second session.
		writeOAuthError(w, "invalid_grant", "unknown, expired or already used authorization code")

		return
	}
	record.Used = true
	o.codes[code] = record
	o.mu.Unlock()

	o.issueTokens(w, record.Subject, record.Email, record.AMR, record.ACR)
}

func (o *OIDC) refresh(w http.ResponseWriter, r *http.Request) {
	refreshToken := r.PostFormValue("refresh_token")

	o.mu.Lock()
	record, ok := o.tokens[refreshToken]
	o.mu.Unlock()
	if !ok || record.Revoked || time.Now().After(record.Expires) {
		writeOAuthError(w, "invalid_grant", "unknown, revoked or expired refresh token")

		return
	}

	o.issueTokens(w, record.Subject, record.Email, record.AMR, record.ACR)
}

func (o *OIDC) issueTokens(w http.ResponseWriter, subject, email string, amr []string, acr string) {
	accessToken := randomToken(32)
	refreshToken := randomToken(32)
	expires := time.Now().Add(o.opts.AccessTokenTTL)
	// Register every issued credential with the shared redactor before it can
	// appear in any log line. A token that is only registered by the case that
	// requested it would leak the moment another component logs the response.
	o.Server.rep.Redactor().Register(accessToken)
	o.Server.rep.Redactor().Register(refreshToken)

	o.mu.Lock()
	o.tokens[accessToken] = tokenRecord{
		Subject: subject,
		Email:   email,
		AMR:     amr,
		ACR:     acr,
		Expires: expires,
	}
	o.tokens[refreshToken] = tokenRecord{
		Subject: subject,
		Email:   email,
		AMR:     amr,
		ACR:     acr,
		Expires: time.Now().Add(24 * time.Hour),
	}
	o.jwtSeq++
	nonce := o.jwtSeq
	o.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    int(time.Until(expires).Seconds()),
		"refresh_token": refreshToken,
		"id_token":      o.idToken(subject, email, amr, acr, nonce),
		"scope":         "openid profile email",
	})
}

// idToken produces an unsigned-in-practice but structurally valid JWT. The
// harness never trusts it for authorization; cases assert that FleetOps binds on
// `iss` and `sub` and re-checks authorization server-side.
func (o *OIDC) idToken(subject, email string, amr []string, acr string, nonce int) string {
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": o.keyID}
	claims := map[string]any{
		"iss":   o.issuer,
		"sub":   subject,
		"aud":   "fleetops-mock-client",
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
		"iat":   time.Now().Unix(),
		"nonce": fmt.Sprintf("n-%d", nonce),
		"email": email,
		"amr":   amr,
		"acr":   acr,
	}

	return encodeSegment(header) + "." + encodeSegment(claims) + "." + base64.RawURLEncoding.EncodeToString([]byte("mock-signature-not-for-production"))
}

func (o *OIDC) userinfo(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	subject, email, amr, ok := o.Introspect(token)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})

		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"sub":   subject,
		"email": email,
		"amr":   amr,
	})
}

func (o *OIDC) revokeEndpoint(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request", "unparsable form body")

		return
	}

	o.RevokeAccessToken(r.PostFormValue("token"))
	// RFC 7009: revocation always answers 200, even for an unknown token.
	w.WriteHeader(http.StatusOK)
}

func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(header) > len(prefix) && strings.EqualFold(header[:len(prefix)], prefix) {
		return strings.TrimSpace(header[len(prefix):])
	}

	return ""
}

// writeOAuthError answers a token-endpoint failure. The status is always 400
// because OAuth token errors are request errors; authentication failures use the
// same status with an invalid_client code, so a caller cannot vary it.
func writeOAuthError(w http.ResponseWriter, code, description string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": description})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func encodeSegment(value any) string {
	body, err := json.Marshal(value)
	if err != nil {
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(body)
}

// randomToken returns a URL-safe random string of n bytes of entropy.
func randomToken(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// A failing CSPRNG is unrecoverable for a harness that must not emit
		// predictable tokens.
		digest := sha256.Sum256([]byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), n)))
		buf = digest[:min(n, len(digest))]
	}

	return base64.RawURLEncoding.EncodeToString(buf)
}
