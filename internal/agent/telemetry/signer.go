package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/identity"
)

// KeySigner authenticates the Agent's telemetry requests with its enrolled ML-DSA-65 key.
//
// The private key stays in the Agent data directory; this adapter only adds the signed
// headers. It is the concrete implementation of the Signer seam that Issue #5 left open.
type KeySigner struct {
	AgentID string
	Key     identity.KeyPair
	// Provider resolves the current active key when set. A rotation loop updates the key file
	// without rebuilding the transport, so the next request signs with the new key.
	Provider func() (identity.KeyPair, error)
	Now      func() time.Time
}

// Sign implements Signer.
func (s KeySigner) Sign(_ context.Context, request *http.Request, body []byte) error {
	if s.AgentID == "" {
		return errors.New("agent identity is required for request signing")
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	key := s.Key
	if s.Provider != nil {
		resolved, err := s.Provider()
		if err != nil {
			return fmt.Errorf("load current Agent key: %w", err)
		}
		key = resolved
	}
	request.Header.Set(identity.HeaderAgentID, strings.TrimSpace(s.AgentID))
	return identity.SignRequest(key, request, body, now())
}

var _ Signer = KeySigner{}
