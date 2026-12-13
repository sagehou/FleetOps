package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

// Agent log routes, frozen by the contract.
const (
	pathLogClaim = "/api/v1/agent/log-requests/claim"
	pathLogChunk = "/api/v1/agent/log-requests/%s/chunks"
)

// ClaimLogRequest asks for one leased log request.
//
// The request carries no body. Agent authentication signs the exact bytes sent, which are
// none; sending a JSON placeholder would make the signature cover bytes the server never
// reads. A 204 answer is the explicit "nothing to do" result, not an error.
func (c *HTTPClient) ClaimLogRequest(ctx context.Context) (*generated.AgentLogRequest, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+pathLogClaim, nil)
	if err != nil {
		return nil, fmt.Errorf("build log claim request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	if err := c.signer.Sign(ctx, request, nil); err != nil {
		return nil, fmt.Errorf("sign log claim request: %w", err)
	}
	response, err := c.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRetryable, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, classifyStatus(response.StatusCode)
	}
	if length := response.ContentLength; length > c.maxResponse {
		return nil, fmt.Errorf("%w: log claim response is %d bytes, limit is %d", ErrPermanent, length, c.maxResponse)
	}
	var claimed generated.AgentLogRequest
	if err := json.NewDecoder(io.LimitReader(response.Body, c.maxResponse)).Decode(&claimed); err != nil {
		return nil, fmt.Errorf("%w: decode log claim: %w", ErrPermanent, err)
	}
	if strings.TrimSpace(claimed.RequestID) == "" || strings.TrimSpace(string(claimed.NodeID)) == "" ||
		strings.TrimSpace(claimed.Target) == "" || claimed.Lines <= 0 || claimed.MaxBytes <= 0 ||
		claimed.Deadline.IsZero() {
		return nil, fmt.Errorf("%w: the log request is incomplete", ErrPermanent)
	}
	return &claimed, nil
}

// SubmitLogChunk delivers one idempotent chunk.
//
// A 409 is permanent for this request: the server no longer holds it, so retrying or
// continuing to read cannot succeed. The sequence in the body is what makes a retried
// delivery safe, and the acknowledgement's canceled flag is the server's explicit stop.
func (c *HTTPClient) SubmitLogChunk(ctx context.Context, requestID string, chunk generated.AgentLogChunkRequest) (generated.AgentLogChunkAck, error) {
	var ack generated.AgentLogChunkAck
	if strings.TrimSpace(requestID) == "" {
		return ack, fmt.Errorf("%w: request id is required", ErrPermanent)
	}
	path := fmt.Sprintf(pathLogChunk, url.PathEscape(requestID))
	if err := c.post(ctx, path, chunk, &ack); err != nil {
		return ack, err
	}
	return ack, nil
}
