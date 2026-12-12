package telemetry

import (
	"context"
	"errors"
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
	Now     func() time.Time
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
	request.Header.Set(identity.HeaderAgentID, strings.TrimSpace(s.AgentID))
	return identity.SignRequest(s.Key, request, body, now())
}

var _ Signer = KeySigner{}
