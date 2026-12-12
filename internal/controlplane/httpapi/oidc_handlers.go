package httpapi

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
)

func (s *Server) handleListEnabledProviders(w http.ResponseWriter, r *http.Request) {
	providers, err := s.oidc.ListEnabledProviders(r.Context())
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.OidcProviderSummaryList{Items: make([]generated.OidcProviderSummary, 0, len(providers))}
	for _, provider := range providers {
		response.Items = append(response.Items, generated.OidcProviderSummary{
			ID:          provider.ID,
			DisplayName: provider.DisplayName,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleOIDCAuthorize(w http.ResponseWriter, r *http.Request, actx *app.AuthContext) {
	if actx != nil {
		// Linking is a state-changing action for an authenticated session, so it needs the same
		// CSRF protection as every other mutation even though the route also serves anonymous login.
		if err := s.auth.CheckCSRF(r.Context(), *actx, r.Header.Get(csrfHeaderName)); err != nil {
			problem(w, r, err)
			return
		}
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	request := generated.OidcAuthorizeRequest{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := decodeBody(raw, &request); err != nil {
			problem(w, r, err)
			return
		}
	}
	redirectAfter := ""
	if request.RedirectAfter != nil {
		redirectAfter = *request.RedirectAfter
	}
	plain := ""
	if request.Password != nil {
		plain = *request.Password
	}
	result, err := s.oidc.BeginAuthorization(r.Context(), s.requestOrigin(r),
		r.PathValue("providerId"), redirectAfter, plain, clientIP(r), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	parsed, err := url.Parse(result.AuthorizationURL)
	if err != nil {
		problem(w, r, app.NewAuthError(app.AuthCodeInternal, "the authorization URL could not be built"))
		return
	}
	state := parsed.Query().Get("state")
	if state == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeInternal, "the authorization transaction is invalid"))
		return
	}
	s.setCookie(w, oidcStateCookieName, state, "/api/v1/auth/oidc", 15*time.Minute)
	writeJSON(w, http.StatusOK, generated.OidcAuthorizeResult{
		AuthorizationURL: result.AuthorizationURL,
		ExpiresAt:        result.ExpiresAt,
	})
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	state := query.Get("state")
	cookie, cookieErr := r.Cookie(oidcStateCookieName)
	if cookieErr != nil || state == "" || cookie.Value == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(cookie.Value)) != 1 {
		problem(w, r, app.NewAuthError(app.AuthCodeOIDCFailed, "the authorization transaction is not valid"))
		return
	}
	s.clearCookie(w, oidcStateCookieName, "/api/v1/auth/oidc")
	result, err := s.oidc.CompleteAuthorization(r.Context(), s.requestOrigin(r),
		query.Get("code"), state, clientIP(r))
	if err != nil {
		problem(w, r, err)
		return
	}
	destination := result.RedirectAfter
	if destination == "" {
		destination = "/"
	}
	switch {
	case result.Session != nil:
		s.setCookie(w, sessionCookieName, result.Session.SessionToken, "/", 0)
		http.Redirect(w, r, destination, http.StatusFound)
	case result.MFAPending != nil:
		s.setCookie(w, mfaCookieName, result.MFAPending.ChallengeID, "/api/v1/auth/mfa", 10*time.Minute)
		location := "/login#challenge=" + url.QueryEscape(result.MFAPending.ChallengeID) +
			"&next=" + url.QueryEscape(destination) +
			"&next_step=" + url.QueryEscape(string(result.MFAPending.NextStep))
		if result.MFAPending.TOTPSecret != "" {
			location += "&secret=" + url.QueryEscape(result.MFAPending.TOTPSecret)
		}
		if result.MFAPending.OTPAuthURI != "" {
			location += "&uri=" + url.QueryEscape(result.MFAPending.OTPAuthURI)
		}
		http.Redirect(w, r, location, http.StatusFound)
	case result.Linked:
		http.Redirect(w, r, "/account", http.StatusFound)
	default:
		http.Redirect(w, r, destination, http.StatusFound)
	}
}

func (s *Server) handleListLinks(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	identities, err := s.auth.ListLinkedIdentities(r.Context(), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.LinkedIdentityList{Items: make([]generated.LinkedIdentity, 0, len(identities))}
	for _, identity := range identities {
		item := generated.LinkedIdentity{
			ID:         identity.ID,
			ProviderID: identity.ProviderID,
			Issuer:     identity.Issuer,
			Subject:    identity.Subject,
			LinkedAt:   identity.LinkedAt,
		}
		if identity.ProviderDisplayName != "" {
			name := identity.ProviderDisplayName
			item.ProviderDisplayName = &name
		}
		response.Items = append(response.Items, item)
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleUnlink(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := s.auth.UnlinkIdentity(r.Context(), actx, r.PathValue("identityId")); err != nil {
		problem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListProviders(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	providers, err := s.oidc.ListProviders(r.Context(), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.OidcProviderList{Items: make([]generated.OidcProvider, 0, len(providers))}
	for _, provider := range providers {
		response.Items = append(response.Items, apiOIDCProvider(provider))
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleCreateProvider(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if strings.TrimSpace(r.Header.Get(idempotencyKeyHeader)) == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required for a create"))
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.OidcProviderInput
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	provider, err := s.oidc.CreateProvider(r.Context(), actx, apiProviderInput(request,
		r.Header.Get(idempotencyKeyHeader), bodyDigest(raw)))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, apiOIDCProvider(provider))
}

func (s *Server) handleUpdateProvider(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.OidcProviderInput
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	provider, err := s.oidc.UpdateProvider(r.Context(), actx, r.PathValue("providerId"),
		apiProviderInput(request, "", ""))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiOIDCProvider(provider))
}

func (s *Server) handleDeleteProvider(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := s.oidc.DeleteProvider(r.Context(), actx, r.PathValue("providerId")); err != nil {
		problem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestProvider(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	result, err := s.oidc.TestProvider(r.Context(), actx, r.PathValue("providerId"))
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.OidcProviderTestResult{Ok: result.OK, Issuer: result.Issuer}
	authorizationValid := result.AuthorizationEndpointValid
	tokenValid := result.TokenEndpointValid
	jwksValid := result.JWKSURIValid
	response.AuthorizationEndpointValid = &authorizationValid
	response.TokenEndpointValid = &tokenValid
	response.JwksURIValid = &jwksValid
	if result.Detail != "" {
		detail := result.Detail
		response.Detail = &detail
	}
	writeJSON(w, http.StatusOK, response)
}

func apiProviderInput(request generated.OidcProviderInput, idempotencyKey, requestHash string) app.OIDCProviderInput {
	enabled := request.Enabled != nil && *request.Enabled
	trust := request.TrustIdpMFA != nil && *request.TrustIdpMFA
	auto := request.AutoProvision != nil && *request.AutoProvision
	return app.OIDCProviderInput{
		Slug:            request.Slug,
		DisplayName:     request.DisplayName,
		Issuer:          request.Issuer,
		ClientID:        request.ClientID,
		ClientSecretRef: request.ClientSecretRef,
		Scopes:          request.Scopes,
		RedirectURI:     request.RedirectURI,
		Enabled:         enabled,
		TrustIDPMFA:     trust,
		AutoProvision:   auto,
		Allowlist:       request.Allowlist,
		IdempotencyKey:  idempotencyKey,
		RequestHash:     requestHash,
	}
}

func apiOIDCProvider(provider app.OIDCProvider) generated.OidcProvider {
	return generated.OidcProvider{
		ID:              provider.ID,
		Slug:            provider.Slug,
		DisplayName:     provider.DisplayName,
		Issuer:          provider.Issuer,
		ClientID:        provider.ClientID,
		ClientSecretRef: provider.ClientSecretRef,
		Scopes:          provider.Scopes,
		RedirectURI:     provider.RedirectURI,
		Enabled:         provider.Enabled,
		TrustIdpMFA:     provider.TrustIDPMFA,
		AutoProvision:   provider.AutoProvision,
		Allowlist:       provider.Allowlist,
		CreatedAt:       provider.CreatedAt,
		UpdatedAt:       provider.UpdatedAt,
	}
}
