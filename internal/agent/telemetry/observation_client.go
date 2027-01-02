package telemetry

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

const (
	pathObservationClaim  = "/api/v1/agent/observations/claim"
	pathObservationResult = "/api/v1/agent/observations/%s/result"
)

// ObservationClaimResponse is the bounded batch returned by the read-only observation claim.
type ObservationClaimResponse struct {
	Requests   []generated.ObservationRequest
	ServerTime generated.Timestamp
}

// ObservationClient is the read-only observation transport for an Agent.
type ObservationClient interface {
	ClaimObservations(ctx context.Context, agentID string) (ObservationClaimResponse, error)
	ReportObservation(ctx context.Context, observationID string, result generated.ObservationResultRequest) (generated.ObservationResultAck, error)
}

// ClaimObservations fetches pending read-only observation requests for this Agent.
func (c *HTTPClient) ClaimObservations(ctx context.Context, agentID string) (ObservationClaimResponse, error) {
	var response ObservationClaimResponse
	if strings.TrimSpace(agentID) == "" {
		return response, fmt.Errorf("%w: agent id is required", ErrPermanent)
	}
	var claimed generated.ObservationClaimResponse
	if err := c.post(ctx, pathObservationClaim, generated.ObservationClaimRequest{
		AgentID: generated.AgentIdentityID(agentID),
	}, &claimed); err != nil {
		return response, err
	}
	return ObservationClaimResponse{Requests: claimed.Requests, ServerTime: claimed.ServerTime}, nil
}

// ReportObservation sends one terminal structured result for a claimed request.
func (c *HTTPClient) ReportObservation(ctx context.Context, observationID string,
	result generated.ObservationResultRequest) (generated.ObservationResultAck, error) {
	var ack generated.ObservationResultAck
	if strings.TrimSpace(observationID) == "" {
		return ack, fmt.Errorf("%w: observation id is required", ErrPermanent)
	}
	path := fmt.Sprintf(pathObservationResult, url.PathEscape(observationID))
	if err := c.post(ctx, path, result, &ack); err != nil {
		return ack, err
	}
	return ack, nil
}

var _ ObservationClient = (*HTTPClient)(nil)
