package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDC mechanics.
//
// The provider is configured by an administrator and the callback is unauthenticated, so every
// check here is defensive: exact issuer, exact redirect URI, audience, signature, expiry, nonce and
// PKCE. The identity key returned to the service is (issuer, subject); email is carried only as
// display data and is never used to find or link an account.

// OIDCDiscovery is the subset of provider metadata FleetOps verifies.
type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// OIDCClaims is the verified ID Token payload FleetOps uses.
type OIDCClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	Name              string   `json:"name"`
	PreferredUsername string   `json:"preferred_username"`
	Nonce             string   `json:"nonce"`
	ACR               string   `json:"acr"`
	AMR               []string `json:"amr"`
}

// HasMFA reports whether the provider asserted a second factor.
//
// It is evidence only when the provider's trust policy enables it; the service never grants a role
// or links an account because of this value.
func (c OIDCClaims) HasMFA() bool {
	for _, method := range c.AMR {
		switch strings.ToLower(method) {
		case "mfa", "otp", "hwk", "swk", "fido":
			return true
		}
	}
	lowerACR := strings.ToLower(c.ACR)
	return strings.Contains(lowerACR, "mfa") || strings.Contains(lowerACR, "multi-factor")
}

// OIDCClient performs discovery and token verification.
//
// HTTPClient is injectable so a test can trust its own TLS certificate; AllowInsecureHTTP exists
// only for the mock provider used by the Actions integration tests and is false in production.
type OIDCClient struct {
	HTTPClient        *http.Client
	AllowInsecureHTTP bool
	Now               func() time.Time
}

func (c OIDCClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func (c OIDCClient) context(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, c.httpClient())
}

// ValidateProviderURL accepts an absolute issuer or redirect URL.
//
// A fragment, userinfo or query is refused because none has a defined meaning for an issuer and a
// surprising value would make the exact-match rules ambiguous.
func ValidateProviderURL(raw string, allowInsecureHTTP bool) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("provider URL is not a valid URL")
	}
	if parsed.Scheme != "https" && (!allowInsecureHTTP || parsed.Scheme != "http") {
		return errors.New("provider URL must use https")
	}
	if parsed.Host == "" {
		return errors.New("provider URL must include a host")
	}
	if parsed.User != nil {
		return errors.New("provider URL must not include userinfo")
	}
	if parsed.Fragment != "" || parsed.RawQuery != "" {
		return errors.New("provider URL must not include a query or fragment")
	}
	return nil
}

// Discover fetches and validates the provider metadata.
func (c OIDCClient) Discover(ctx context.Context, issuer string) (OIDCDiscovery, error) {
	if err := ValidateProviderURL(issuer, c.AllowInsecureHTTP); err != nil {
		return OIDCDiscovery{}, err
	}
	provider, err := oidc.NewProvider(c.context(ctx), issuer)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("openid discovery failed: %w", err)
	}
	var discovery OIDCDiscovery
	if err := provider.Claims(&discovery); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("read discovery document: %w", err)
	}
	if discovery.Issuer != issuer {
		return OIDCDiscovery{}, errors.New("discovery issuer does not match the configured issuer")
	}
	for name, endpoint := range map[string]string{
		"authorization_endpoint": discovery.AuthorizationEndpoint,
		"token_endpoint":         discovery.TokenEndpoint,
		"jwks_uri":               discovery.JWKSURI,
	} {
		if err := ValidateProviderURL(endpoint, c.AllowInsecureHTTP); err != nil {
			return OIDCDiscovery{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	return discovery, nil
}

// ExchangeAndVerify redeems the authorization code and verifies the ID Token.
//
// The returned claims are already checked for signature, issuer, audience, expiry and nonce. The
// access token is discarded: FleetOps does not call the provider's APIs.
func (c OIDCClient) ExchangeAndVerify(
	ctx context.Context,
	issuer, clientID, clientSecret, redirectURI string,
	scopes []string,
	code, codeVerifier, expectedNonce string,
) (OIDCClaims, error) {
	if err := ValidateProviderURL(issuer, c.AllowInsecureHTTP); err != nil {
		return OIDCClaims{}, err
	}
	httpCtx := c.context(ctx)
	provider, err := oidc.NewProvider(httpCtx, issuer)
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("openid discovery failed: %w", err)
	}
	config := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       scopes,
	}
	token, err := config.Exchange(httpCtx, code, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("authorization code exchange failed: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return OIDCClaims{}, errors.New("token response did not include an id_token")
	}
	verifier := provider.Verifier(&oidc.Config{
		ClientID:             clientID,
		SupportedSigningAlgs: []string{"RS256", "PS256", "ES256"},
	})
	idToken, err := verifier.Verify(httpCtx, rawIDToken)
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("id_token verification failed: %w", err)
	}
	var claims OIDCClaims
	if err := idToken.Claims(&claims); err != nil {
		return OIDCClaims{}, fmt.Errorf("read id_token claims: %w", err)
	}
	if claims.Issuer != issuer {
		return OIDCClaims{}, errors.New("id_token issuer does not match the configured issuer")
	}
	if expectedNonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return OIDCClaims{}, errors.New("id_token nonce does not match the transaction")
	}
	if claims.Subject == "" {
		return OIDCClaims{}, errors.New("id_token has no subject")
	}
	return claims, nil
}

// ReadSecretFile reads a secret from a file that an operator mounted.
//
// The value is never logged. A group- or world-writable file is refused: a secret that another local
// account can replace is not a secret. The returned value is trimmed of a trailing newline, which is
// what every editor and secret volume adds.
func ReadSecretFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("secret file path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read secret file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("secret path is not a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", errors.New("secret file must not be group- or world-writable")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open secret file: %w", err)
	}
	defer file.Close()
	limited := io.LimitReader(file, 8*1024+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", fmt.Errorf("read secret file: %w", err)
	}
	if len(data) > 8*1024 {
		return "", errors.New("secret file is larger than 8 KiB")
	}
	secret := strings.TrimRight(string(data), "\r\n")
	if strings.TrimSpace(secret) == "" {
		return "", errors.New("secret file is empty")
	}
	return secret, nil
}

// AuthorizationURL builds the provider redirect with state, nonce and S256 PKCE.
func AuthorizationURL(endpoint oauth2.Endpoint, clientID, redirectURI string, scopes []string, state, nonce, challenge string) string {
	config := &oauth2.Config{
		ClientID:    clientID,
		Endpoint:    endpoint,
		RedirectURL: redirectURI,
		Scopes:      scopes,
	}
	return config.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}
