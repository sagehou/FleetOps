package agents

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// AuthenticateAgentRequest verifies the ML-DSA-65 signature on one Agent request and
// returns the Agent principal the telemetry and configuration services expect.
//
// The identity, key and status come from the Control Plane store, never from the request:
// an Agent can name its own id in a header, but it cannot choose its node, its owning user
// or its lifecycle state. A replayed request is refused through a bounded in-memory nonce
// window; #30 replaces that with the shared revocation-aware verifier when it lands.
func (s *Service) AuthenticateAgentRequest(ctx context.Context, request *http.Request, body []byte) (app.Actor, error) {
	if request == nil {
		return app.Actor{}, ErrInvalidToken
	}
	agentID := strings.TrimSpace(request.Header.Get(identity.HeaderAgentID))
	if agentID == "" {
		return app.Actor{}, ErrInvalidToken
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, agentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			// Do not reveal whether the identity exists.
			return app.Actor{}, ErrInvalidToken
		}
		return app.Actor{}, fmt.Errorf("read Agent identity: %w", err)
	}
	// A rotation_required identity may still authenticate its own rotation request. Every
	// operation handler re-checks the lifecycle state it requires; authentication alone grants
	// nothing.
	if !agent.IsActive() && agent.Status() != contract.AgentIdentityStatusRotationRequired {
		return app.Actor{}, ErrInvalidToken
	}
	now := s.now()
	keys, err := s.store.Agents().ListAgentIdentityKeys(ctx, agent.ID)
	if err != nil {
		return app.Actor{}, fmt.Errorf("read Agent key history: %w", err)
	}
	if len(keys) == 0 {
		// Forward compatibility for a row enrolled before the key-history migration.
		keys = []domain.AgentIdentityKey{{
			AgentID:     agent.ID,
			Fingerprint: agent.PublicKeyFingerprint,
			Algorithm:   agent.KeyAlgorithm,
			PublicKey:   agent.PublicKey,
			Status:      domain.AgentKeyStatusActive,
			CreatedAt:   agent.KeyCreatedAt,
		}}
	}
	verified := false
	for _, key := range keys {
		if !key.IsVerifiableAt(now) || !key.WasCreatedAtOrBefore(now) {
			continue
		}
		publicKey, parseErr := decodeAgentKey(key)
		if parseErr != nil {
			continue
		}
		// The adapter reads the body once and passes the same bytes it will decode. Verifying a
		// different payload than the one a handler acts on would make the signature decorative.
		if verifyErr := identity.VerifyRequest(publicKey, request, body, now); verifyErr == nil {
			verified = true
			break
		}
	}
	if !verified {
		return app.Actor{}, ErrInvalidToken
	}
	nonce := strings.TrimSpace(request.Header.Get(identity.HeaderNonce))
	if !s.acceptNonce(nonce, now) {
		return app.Actor{}, ErrInvalidToken
	}
	owning := agent.OwningUserID
	return app.Actor{
		Principal: domain.Principal{
			Kind:        contract.PrincipalKindAgent,
			ID:          agent.ID,
			DisplayName: agent.DisplayName,
		},
		OwningUserID: &owning,
		Scopes: []domain.ResourceScope{{
			Type: contract.ScopeTypeNode,
			ID:   agent.NodeID,
		}},
		Transport: domain.TransportAgent,
	}, nil
}

// acceptNonce records one request nonce for the freshness window and reports whether it
// was new. Bounded pruning keeps a long-lived process from growing without limit.
func (s *Service) acceptNonce(nonce string, now domain.Timestamp) bool {
	if nonce == "" {
		return false
	}
	cutoff := now.Add(-identity.MaxRequestSkew)
	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	for value, expires := range s.nonces {
		if expires.Before(cutoff) {
			delete(s.nonces, value)
		}
	}
	if _, seen := s.nonces[nonce]; seen {
		return false
	}
	s.nonces[nonce] = now.Add(identity.MaxRequestSkew)
	return true
}
