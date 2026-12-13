package httpapi

import (
	"bytes"
	"mime"
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// handleListAgentCredentials returns credential metadata only.
func (s *Server) handleListAgentCredentials(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	records, err := s.cfg.Credentials.ListCredentials(r.Context(),
		actx.Actor(domain.TransportREST), r.PathValue("agentId"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.AgentCredentialList{Items: make([]generated.AgentCredential, 0, len(records))}
	for _, record := range records {
		response.Items = append(response.Items, apiCredential(record))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleCreateAgentCredential issues a static token or OAuth client and shows the secret once.
func (s *Server) handleCreateAgentCredential(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.AgentCredentialCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	input := app.CredentialCreateInput{
		AgentID:   r.PathValue("agentId"),
		Kind:      domain.CredentialKind(request.Kind),
		Name:      request.Name,
		Issuer:    optionalString(request.Issuer),
		ExpiresAt: request.ExpiresAt,
	}
	if request.ExpiresInDays != nil {
		input.ExpiresInDays = int(*request.ExpiresInDays)
	}
	if request.Permanent != nil {
		input.Permanent = *request.Permanent
	}
	issued, err := s.cfg.Credentials.CreateCredential(r.Context(), actx.Actor(domain.TransportREST), input)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusCreated, apiCredentialIssued(issued))
}

// handleRotateAgentCredential replaces the active secret.
func (s *Server) handleRotateAgentCredential(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	issued, err := s.cfg.Credentials.RotateCredential(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("agentId"), r.PathValue("credentialId"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiCredentialIssued(issued))
}

// handleRevokeAgentCredential revokes a credential immediately.
func (s *Server) handleRevokeAgentCredential(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	reason := ""
	if len(bytes.TrimSpace(raw)) > 0 {
		var request generated.AgentCredentialRevoke
		if err := decodeBody(raw, &request); err != nil {
			problem(w, r, err)
			return
		}
		if request.Reason != nil {
			reason = *request.Reason
		}
	}
	record, err := s.cfg.Credentials.RevokeCredential(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("agentId"), r.PathValue("credentialId"), reason)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiCredential(record))
}

// handleOAuthToken implements the OAuth 2.0 client-credentials grant.
//
// The client secret is accepted in an HTTP Basic header or in the request body. It is never read
// from the URL or query string and never echoed in a Problem document.
func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	issuer, clientID, clientSecret, grantType, err := parseOAuthTokenRequest(w, r)
	if err != nil {
		if authErr, ok := app.AsAuthError(err); ok && authErr.Code == app.AuthCodeInvalidClient {
			w.Header().Set("WWW-Authenticate", `Basic realm="fleetops-oauth", charset="UTF-8"`)
		}
		problem(w, r, err)
		return
	}
	if grantType != "client_credentials" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnsupportedGrantType,
			"only the client_credentials grant is supported"))
		return
	}
	token, err := s.cfg.Credentials.IssueClientCredentialsToken(r.Context(), issuer, clientID, clientSecret)
	if err != nil {
		if authErr, ok := app.AsAuthError(err); ok && authErr.Code == app.AuthCodeInvalidClient {
			w.Header().Set("WWW-Authenticate", `Basic realm="fleetops-oauth", charset="UTF-8"`)
		}
		problem(w, r, serviceError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, generated.OAuthAccessToken{
		AccessToken: token.AccessToken,
		TokenType:   token.TokenType,
		ExpiresIn:   int64(token.ExpiresIn),
	})
}

// handleOAuthRotate rotates an OAuth client secret using the current secret as proof of
// possession. No browser session is involved; the new secret is returned once and cached never.
func (s *Server) handleOAuthRotate(w http.ResponseWriter, r *http.Request) {
	issuer, clientID, clientSecret, grantType, err := parseOAuthTokenRequest(w, r)
	if err != nil {
		if authErr, ok := app.AsAuthError(err); ok && authErr.Code == app.AuthCodeInvalidClient {
			w.Header().Set("WWW-Authenticate", `Basic realm="fleetops-oauth", charset="UTF-8"`)
		}
		problem(w, r, err)
		return
	}
	if grantType != "client_credentials" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnsupportedGrantType,
			"only the client_credentials grant is supported"))
		return
	}
	issued, err := s.cfg.Credentials.RotateClientSecret(r.Context(), issuer, clientID, clientSecret)
	if err != nil {
		if authErr, ok := app.AsAuthError(err); ok && authErr.Code == app.AuthCodeInvalidClient {
			w.Header().Set("WWW-Authenticate", `Basic realm="fleetops-oauth", charset="UTF-8"`)
		}
		problem(w, r, serviceError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, apiCredentialIssued(issued))
}

// parseOAuthTokenRequest reads the declared form or JSON shape, preferring HTTP Basic
// credentials when present. Conflicting duplicate credentials are refused rather than silently
// choosing one.
func parseOAuthTokenRequest(w http.ResponseWriter, r *http.Request) (string, string, string, string, error) {
	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType := ""
	if contentType != "" {
		parsed, _, parseErr := mime.ParseMediaType(contentType)
		if parseErr != nil {
			return "", "", "", "", app.NewAuthError(app.AuthCodeUnsupportedMediaType, "the Content-Type is not valid")
		}
		mediaType = parsed
	}
	formIssuer, formID, formSecret, grantType := "", "", "", ""
	switch mediaType {
	case "application/json", "":
		raw, err := readBody(w, r, 8*1024)
		if err != nil {
			return "", "", "", "", err
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var request generated.OAuthClientCredentialsRequest
			if err := decodeBody(raw, &request); err != nil {
				return "", "", "", "", err
			}
			formIssuer = request.Issuer
			formID = request.ClientID
			formSecret = request.ClientSecret
			grantType = request.GrantType
		}
	case "application/x-www-form-urlencoded":
		r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
		if err := r.ParseForm(); err != nil {
			return "", "", "", "", app.NewAuthError(app.AuthCodePayloadTooLarge, "the token request is too large or unreadable")
		}
		formIssuer = r.PostForm.Get("issuer")
		formID = r.PostForm.Get("client_id")
		formSecret = r.PostForm.Get("client_secret")
		grantType = r.PostForm.Get("grant_type")
	default:
		return "", "", "", "", app.NewAuthError(app.AuthCodeUnsupportedMediaType,
			"send application/x-www-form-urlencoded or application/json")
	}
	basicID, basicSecret, hasBasic := r.BasicAuth()
	if hasBasic {
		if formID != "" && formID != basicID {
			return "", "", "", "", app.NewAuthError(app.AuthCodeInvalidClient, "the client credentials are not valid")
		}
		if formSecret != "" && formSecret != basicSecret {
			return "", "", "", "", app.NewAuthError(app.AuthCodeInvalidClient, "the client credentials are not valid")
		}
		formID, formSecret = basicID, basicSecret
	}
	if strings.TrimSpace(formIssuer) == "" || strings.TrimSpace(formID) == "" || formSecret == "" {
		return "", "", "", "", app.NewAuthError(app.AuthCodeInvalidClient, "the client credentials are not valid")
	}
	return strings.TrimSpace(formIssuer), strings.TrimSpace(formID), formSecret, strings.TrimSpace(grantType), nil
}

// apiCredential maps one stored credential without exposing a secret.
func apiCredential(record domain.AgentCredential) generated.AgentCredential {
	out := generated.AgentCredential{
		ID:              record.ID,
		AgentID:         generated.AgentIdentityID(record.AgentID),
		Kind:            generated.AgentCredentialKind(record.Kind),
		Name:            record.Name,
		Status:          generated.AgentCredentialStatus(record.Status),
		ExpiresAt:       record.ExpiresAt,
		CreatedAt:       record.CreatedAt,
		UpdatedAt:       record.UpdatedAt,
		RevokedAt:       record.RevokedAt,
		SecretRotatedAt: record.SecretRotatedAt,
		RemindedAt:      record.RemindedAt,
	}
	if record.ClientID != "" {
		out.ClientID = pointer(record.ClientID)
	}
	if record.Issuer != "" {
		out.Issuer = pointer(record.Issuer)
	}
	if record.CreatedBy != "" {
		createdBy := generated.UserID(record.CreatedBy)
		out.CreatedBy = &createdBy
	}
	if record.RevocationReason != "" {
		out.RevocationReason = pointer(record.RevocationReason)
	}
	if fingerprint := currentFingerprint(record); fingerprint != "" {
		out.Fingerprint = pointer(fingerprint)
	}
	return out
}

// apiCredentialIssued maps the one-time secret response.
func apiCredentialIssued(issued app.CredentialIssued) generated.AgentCredentialIssued {
	out := generated.AgentCredentialIssued{
		Credential:              apiCredential(issued.Credential),
		Secret:                  issued.Secret,
		PreviousSecretExpiresAt: issued.PreviousSecretExpiresAt,
	}
	if issued.ClientID != "" {
		out.ClientID = pointer(issued.ClientID)
	}
	return out
}

// currentFingerprint returns the non-reversible digest prefix of the long-lived secret.
func currentFingerprint(record domain.AgentCredential) string {
	for _, secret := range record.Secrets {
		if secret.NotAfter != nil || secret.RevokedAt != nil {
			continue
		}
		switch secret.Purpose {
		case domain.CredentialSecretPurposeStaticToken, domain.CredentialSecretPurposeClientSecret:
			return secret.Fingerprint
		case domain.CredentialSecretPurposeAccessToken:
			continue
		}
	}
	return ""
}
