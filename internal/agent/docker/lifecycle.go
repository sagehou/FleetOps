package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Lifecycle is the fixed Docker Engine mutation adapter for Issue #21.
//
// It is deliberately a different type from Runtime. Runtime remains read-only by construction:
// its interface has no mutation method, and the discovery collector receives only that interface.
// Lifecycle exposes exactly start, stop and restart for one container identifier, each mapped to
// the Engine's fixed endpoint. There is no method that accepts an Engine path, a query, a CLI
// argument or a command string, so "the Agent can restart one container" cannot become "the Agent
// can call any Engine endpoint".
type Lifecycle struct {
	client *Client
}

var _ adapters.ContainerLifecycle = (*Lifecycle)(nil)

// NewLifecycle builds the mutation adapter from the same pinned client configuration.
func NewLifecycle(config Config) (*Lifecycle, error) {
	client, err := New(config)
	if err != nil {
		return nil, err
	}
	return &Lifecycle{client: client}, nil
}

// NewLifecycleWithClient wraps an existing client so a caller can share the pinned API version.
func NewLifecycleWithClient(client *Client) (*Lifecycle, error) {
	if client == nil {
		return nil, errors.New("docker: client is required")
	}
	return &Lifecycle{client: client}, nil
}

// StartContainer starts one container.
func (l *Lifecycle) StartContainer(ctx context.Context, ref adapters.ContainerRef) error {
	return l.action(ctx, ref, "start")
}

// StopContainer stops one container.
func (l *Lifecycle) StopContainer(ctx context.Context, ref adapters.ContainerRef) error {
	return l.action(ctx, ref, "stop")
}

// RestartContainer restarts one container.
func (l *Lifecycle) RestartContainer(ctx context.Context, ref adapters.ContainerRef) error {
	return l.action(ctx, ref, "restart")
}

// action issues one fixed Engine lifecycle POST.
//
// The path is built from a validated identifier and a verb from a closed set, so the only
// variable part is the container the caller already resolved from the Agent's own observation.
func (l *Lifecycle) action(ctx context.Context, ref adapters.ContainerRef, verb string) error {
	id := strings.TrimSpace(ref.ID)
	if !validContainerID(id) {
		return fmt.Errorf("%w: container id is not a valid identifier", adapters.ErrDenied)
	}
	switch verb {
	case "start", "stop", "restart":
	default:
		return fmt.Errorf("%w: undeclared container lifecycle verb", adapters.ErrDenied)
	}
	return l.client.post(ctx, "/containers/"+id+"/"+verb)
}

// post issues one Engine POST with no body and maps its status onto the adapter vocabulary.
//
// A 204/304 is success: the Engine uses 304 for "already in the requested state", which is the
// idempotent outcome a repeated start or stop should produce. A 4xx is a definite refusal and is
// reported as rejected/not-found/permission-denied; a 5xx or a transport failure after the request
// may have been sent is uncertain, because the side effect may have landed.
func (c *Client) post(ctx context.Context, path string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("%w: build Docker lifecycle request: %w", adapters.ErrOperationRejected, err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return classifyLifecycleTransportError(err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}()
	switch {
	case response.StatusCode == http.StatusNoContent, response.StatusCode == http.StatusNotModified:
		return nil
	case response.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: the Engine does not report this container", adapters.ErrTargetNotFound)
	case response.StatusCode == http.StatusUnauthorized, response.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: the Engine refused the lifecycle request with status %d",
			adapters.ErrPermissionDenied, response.StatusCode)
	case response.StatusCode >= 500:
		return fmt.Errorf("%w: the Engine returned status %d", adapters.ErrOperationUncertain, response.StatusCode)
	default:
		return fmt.Errorf("%w: the Engine returned status %d", adapters.ErrOperationRejected, response.StatusCode)
	}
}

// classifyLifecycleTransportError distinguishes "the request never reached the daemon" from
// "it may have reached the daemon and the answer was lost".
func classifyLifecycleTransportError(err error) error {
	classified := classifyTransportError(err)
	switch {
	case errors.Is(classified, adapters.ErrPermissionDenied):
		return classified
	case errors.Is(classified, adapters.ErrCapabilityUnavailable):
		return classified
	default:
		return fmt.Errorf("%w: %w", adapters.ErrOperationUncertain, err)
	}
}
