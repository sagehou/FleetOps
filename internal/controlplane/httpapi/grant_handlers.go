package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/grantwrite"
	"github.com/sagehou/FleetOps/internal/domain"
)

// encoding/json accepts repeated keys, case-folded names and null for slices.
// On a grant write these can turn a malformed change into a different grant.
// Check the wire form first, then let the generated DTO enforce field types.
func decodeGrantBody(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !utf8.Valid(raw) || !grantValue(dec, 0) {
		return app.NewAuthError(app.AuthCodeValidationFailed, "invalid or ambiguous grant request")
	}
	if _, err := dec.Token(); err != io.EOF {
		return app.NewAuthError(app.AuthCodeValidationFailed, "unexpected data after the grant request")
	}
	return decodeBody(raw, target)
}

func grantValue(dec *json.Decoder, depth int) bool {
	// The deepest allowed value is a field in a scopes array element.
	if depth > 3 {
		return false
	}
	token, err := dec.Token()
	if err != nil || token == nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			for _, c := range name {
				if c != '_' && (c < 'a' || c > 'z') {
					return false
				}
			}
			seen[name] = true
			if !grantValue(dec, depth+1) {
				return false
			}
		}
	case json.Delim('['):
		for dec.More() {
			if !grantValue(dec, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = dec.Token()
	return err == nil
}

func (s *Server) readGrantChange(w http.ResponseWriter, r *http.Request, target any) (string, string, error) {
	if len(r.Header.Values(idempotencyKeyHeader)) > 1 {
		return "", "", app.NewAuthError(app.AuthCodeValidationFailed, "provide one idempotency key")
	}
	key := r.Header.Get(idempotencyKeyHeader)
	if err := grantwrite.ValidateKey(key); err != nil {
		return "", "", err
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		return "", "", err
	}
	return key, bodyDigest(raw), decodeGrantBody(raw, target)
}

func grantScopes(input []generated.ResourceScope) ([]domain.ResourceScope, error) {
	if input == nil {
		return nil, nil
	}
	out := make([]domain.ResourceScope, len(input))
	for i, scope := range input {
		out[i].Type = domain.ScopeType(scope.ScopeType)
		if scope.ScopeID != nil {
			id := *scope.ScopeID
			if len(id) != 36 || uuid.Validate(id) != nil {
				return nil, app.NewAuthError(app.AuthCodeValidationFailed, "scope_id must be a UUID")
			}
			out[i].ID = id
		}
	}
	return out, nil
}

func storedScopes(scopes []domain.ResourceScope) []generated.ResourceScope {
	out := make([]generated.ResourceScope, len(scopes))
	for i, scope := range scopes {
		out[i] = apiScope(scope)
	}
	return out
}

func (s *Server) handleUserScopes(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	id := r.PathValue("userId")
	var snapshot app.UserScopeSnapshot
	if r.Method == http.MethodPatch {
		var patch generated.UserScopesPatch
		key, _, err := s.readGrantChange(w, r, &patch)
		if err != nil {
			problem(w, r, err)
			return
		}
		scopes, err := grantScopes(patch.Scopes)
		if err != nil {
			problem(w, r, err)
			return
		}
		result, err := s.auth.ReplaceUserScopes(r.Context(), actx, id, scopes, patch.ExpectedVersion, key)
		if err != nil {
			problem(w, r, err)
			return
		}
		if result.Replayed {
			w.Header().Set("Idempotency-Replayed", "true")
		}
		snapshot = result.Value
	} else {
		var err error
		snapshot, err = s.auth.UserScopes(r.Context(), actx, id)
		if err != nil {
			problem(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, generated.UserScopes{
		UserID: generated.UserID(snapshot.UserID), Version: snapshot.Version, Scopes: storedScopes(snapshot.Scopes),
	})
}

func (s *Server) handleAgentGrants(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	id := r.PathValue("agentId")
	actor := actx.Actor(domain.TransportREST)
	var snapshot app.GrantSnapshot
	if r.Method == http.MethodPatch {
		var patch generated.AgentGrantsPatch
		key, _, err := s.readGrantChange(w, r, &patch)
		if err != nil {
			problem(w, r, err)
			return
		}
		scopes, err := grantScopes(patch.Scopes)
		if err != nil {
			problem(w, r, err)
			return
		}
		input := app.AgentGrantInput{Scopes: scopes, IdempotencyKey: key}
		if patch.Permissions != nil {
			input.Permissions = make([]domain.Permission, len(patch.Permissions))
			for i, name := range patch.Permissions {
				input.Permissions[i] = domain.Permission(name)
			}
		}
		result, err := s.cfg.Agents.ReplaceGrants(r.Context(), actor, id, input, patch.ExpectedVersion)
		if err != nil {
			problem(w, r, err)
			return
		}
		if result.Replayed {
			w.Header().Set("Idempotency-Replayed", "true")
		}
		snapshot = result.Value
	} else {
		var err error
		snapshot, err = s.cfg.Agents.AgentGrants(r.Context(), actor, id)
		if err != nil {
			problem(w, r, err)
			return
		}
	}
	permissions := make([]string, len(snapshot.Permissions))
	for i, permission := range snapshot.Permissions {
		permissions[i] = string(permission)
	}
	writeJSON(w, http.StatusOK, generated.AgentGrants{
		AgentID: generated.AgentIdentityID(snapshot.AgentID), Version: snapshot.Version,
		Permissions: permissions, Scopes: storedScopes(snapshot.Scopes),
		PermissionsExplicit: snapshot.PermissionsExplicit, ScopesExplicit: snapshot.ScopesExplicit,
	})
}
