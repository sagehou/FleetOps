// Package client signs and sends restricted-helper requests on behalf of the Agent.
//
// It implements the same typed lifecycle interfaces the in-process adapters implement, so the
// controlled-operation executor (#21) switches its adapter implementation without changing the
// plan, task or audit contract. Two properties are deliberately structural:
//
//   - A call without an approved plan binding is refused before anything is written to the
//     socket. A privileged operation can never be anonymous.
//   - The approved Resource identity is checked locally against the concrete target as well as
//     by the helper. The check is cheap, and an executor bug is reported at the call site
//     instead of as a helper refusal after the target has already been resolved twice.
//
// Error mapping preserves the #21 vocabulary: a refusal is Denied/PermissionDenied, a definite
// host failure is OperationRejected, and anything whose side effect may have landed is
// OperationUncertain. An unreachable helper is a capability problem, never a silent fallback.
package client

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// DefaultTimeout bounds one helper round trip.
const DefaultTimeout = 2 * time.Minute

// ErrHelperUnavailable reports that the helper is not installed, not running, or speaks
// another protocol version. It is wrapped together with adapters.ErrCapabilityUnavailable so
// the executor reports it as a capability problem and the Agent can tell a missing helper from
// a refusal.
var ErrHelperUnavailable = errors.New("the restricted privileged helper is unavailable")

// DefaultSocketPath is where the packaged systemd unit places the helper socket.
const DefaultSocketPath = "/run/fleetops-helper/helper.sock"

// Config configures a Client.
type Config struct {
	// SocketPath is the helper's Unix socket. Required.
	SocketPath string
	// AgentID and NodeID are the identity the Agent signs with. Required.
	AgentID string
	NodeID  domain.NodeID
	// Keys loads the current Agent identity key. It is a function rather than a value so a
	// key rotated after start-up is used for the next call instead of a revoked key.
	Keys func() (identity.KeyPair, error)
	// Timeout bounds one round trip. Zero uses DefaultTimeout.
	Timeout time.Duration
	// Now supplies the current instant. Nil uses the system clock.
	Now func() time.Time
	// Nonce generates the single-use nonce. Nil uses 32 random bytes.
	Nonce func() (string, error)
	// Logger receives structured lines without secrets. Nil discards.
	Logger *slog.Logger
}

// Client is one Agent-side helper connection factory.
type Client struct {
	config Config
	now    func() time.Time
	nonce  func() (string, error)
	logger *slog.Logger
}

var (
	_ adapters.ContainerLifecycle = (*Client)(nil)
	_ adapters.UnitLifecycle      = (*Client)(nil)
)

// New validates the configuration.
func New(config Config) (*Client, error) {
	switch {
	case strings.TrimSpace(config.SocketPath) == "":
		return nil, errors.New("helper client: a socket path is required")
	case config.AgentID == "":
		return nil, errors.New("helper client: the agent id is required")
	case config.NodeID == "":
		return nil, errors.New("helper client: the node id is required")
	case config.Keys == nil:
		return nil, errors.New("helper client: an identity key source is required")
	}
	if config.Timeout <= 0 {
		config.Timeout = DefaultTimeout
	}
	if config.Now == nil {
		config.Now = func() time.Time { return time.Now().UTC() }
	}
	if config.Nonce == nil {
		config.Nonce = randomNonce
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	return &Client{config: config, now: config.Now, nonce: config.Nonce, logger: config.Logger}, nil
}

// Describe performs the signed handshake and returns the helper's capabilities.
//
// The Agent uses it at start-up so a missing helper, a wrong pinned key or a protocol
// version mismatch is reported then, not on the first approved task.
func (c *Client) Describe(ctx context.Context) (protocol.Response, error) {
	request, err := c.buildRequest(adapters.OperationBinding{}, protocol.DescribeOperation, protocol.Target{})
	if err != nil {
		return protocol.Response{}, err
	}
	return c.roundTrip(ctx, request)
}

// StartContainer starts one container through the helper.
func (c *Client) StartContainer(ctx context.Context, ref adapters.ContainerRef) error {
	return c.containerCall(ctx, domain.OperationDockerStart, ref)
}

// StopContainer stops one container through the helper.
func (c *Client) StopContainer(ctx context.Context, ref adapters.ContainerRef) error {
	return c.containerCall(ctx, domain.OperationDockerStop, ref)
}

// RestartContainer restarts one container through the helper.
func (c *Client) RestartContainer(ctx context.Context, ref adapters.ContainerRef) error {
	return c.containerCall(ctx, domain.OperationDockerRestart, ref)
}

// StartUnit starts one registered systemd unit through the helper.
func (c *Client) StartUnit(ctx context.Context, ref adapters.UnitRef) error {
	return c.unitCall(ctx, domain.OperationSystemdStart, ref)
}

// StopUnit stops one registered systemd unit through the helper.
func (c *Client) StopUnit(ctx context.Context, ref adapters.UnitRef) error {
	return c.unitCall(ctx, domain.OperationSystemdStop, ref)
}

// RestartUnit restarts one registered systemd unit through the helper.
func (c *Client) RestartUnit(ctx context.Context, ref adapters.UnitRef) error {
	return c.unitCall(ctx, domain.OperationSystemdRestart, ref)
}

// containerCall builds, signs and sends one container lifecycle request.
func (c *Client) containerCall(ctx context.Context, operation string, ref adapters.ContainerRef) error {
	binding, err := c.boundBinding(ctx)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(ref.ID)
	target := protocol.Target{Kind: protocol.TargetKindContainer, ID: id, ResourceID: binding.ResourceID}
	// The approved identity must be the one this concrete container derives. A compose
	// service step fans out into container calls whose approved identity is the service, and
	// this check is what refuses that shape instead of mis-binding it.
	if derived := resourceid.Container(c.config.NodeID, id); derived != binding.ResourceID {
		return fmt.Errorf("%w: a %s target is the approved identity, but the container derives %s",
			adapters.ErrDenied, binding.ResourceID, derived)
	}
	request, err := c.buildRequest(binding, operation, target)
	if err != nil {
		return err
	}
	_, err = c.roundTrip(ctx, request)
	return err
}

// unitCall builds, signs and sends one unit lifecycle request.
func (c *Client) unitCall(ctx context.Context, operation string, ref adapters.UnitRef) error {
	binding, err := c.boundBinding(ctx)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(ref.Name)
	target := protocol.Target{Kind: protocol.TargetKindSystemdUnit, ID: name, ResourceID: binding.ResourceID}
	if derived := resourceid.Unit(c.config.NodeID, name); derived != binding.ResourceID {
		return fmt.Errorf("%w: the approved identity does not describe unit %q", adapters.ErrDenied, name)
	}
	request, err := c.buildRequest(binding, operation, target)
	if err != nil {
		return err
	}
	_, err = c.roundTrip(ctx, request)
	return err
}

// boundBinding returns the approved plan binding, or refuses the call.
func (c *Client) boundBinding(ctx context.Context) (adapters.OperationBinding, error) {
	binding, ok := adapters.OperationBindingFrom(ctx)
	if !ok || !binding.Complete() {
		return adapters.OperationBinding{}, fmt.Errorf(
			"%w: a privileged call requires an approved task binding", adapters.ErrDenied)
	}
	return binding, nil
}

// buildRequest assembles and signs one protocol request.
func (c *Client) buildRequest(binding adapters.OperationBinding, operation string, target protocol.Target) (protocol.Request, error) {
	key, err := c.config.Keys()
	if err != nil {
		return protocol.Request{}, fmt.Errorf("%w: %w: load the agent identity key: %w",
			adapters.ErrCapabilityUnavailable, ErrHelperUnavailable, err)
	}
	requestID, err := idgen.UUID()
	if err != nil {
		return protocol.Request{}, fmt.Errorf("helper client: generate a request id: %w", err)
	}
	nonce, err := c.nonce()
	if err != nil {
		return protocol.Request{}, fmt.Errorf("helper client: generate a nonce: %w", err)
	}
	now := c.now()
	request := protocol.Request{
		Version:         protocol.Version,
		RequestID:       requestID,
		AgentID:         c.config.AgentID,
		NodeID:          c.config.NodeID,
		TaskID:          binding.TaskID,
		StepID:          binding.StepID,
		Operation:       operation,
		Target:          target,
		Plan:            planDocument(binding.Plan),
		PlanFingerprint: binding.PlanFingerprint,
		IssuedAt:        now.Format(time.RFC3339Nano),
		NotBefore:       now.Format(time.RFC3339Nano),
		ExpiresAt:       now.Add(protocol.MaxValidity).Format(time.RFC3339Nano),
		Nonce:           nonce,
		KeyFingerprint:  key.Fingerprint,
	}
	if operation != protocol.DescribeOperation {
		parametersHash, hashErr := protocol.ParametersHash(target.ResourceID)
		if hashErr != nil {
			return protocol.Request{}, fmt.Errorf("helper client: hash the approved parameters: %w", hashErr)
		}
		request.ParametersHash = parametersHash
	}
	canonical, err := request.Canonical()
	if err != nil {
		return protocol.Request{}, err
	}
	signature, err := key.SignPurpose(canonical, protocol.SigningContext)
	if err != nil {
		return protocol.Request{}, fmt.Errorf("helper client: sign the request: %w", err)
	}
	request.Signature = base64.RawURLEncoding.EncodeToString(signature)
	return request, nil
}

// planDocument converts the approved plan projection into the signed helper document.
func planDocument(binding adapters.PlanBinding) protocol.Plan {
	document := protocol.Plan{
		TaskType:           binding.TaskType,
		Risk:               binding.Risk,
		Targets:            make([]protocol.PlanScope, 0, len(binding.Targets)),
		Steps:              make([]protocol.PlanStep, 0, len(binding.Steps)),
		ImpactDigest:       binding.ImpactDigest,
		ImpactGraphVersion: binding.ImpactGraphVersion,
		ImpactCapturedAt:   binding.ImpactCapturedAt,
		PlanBindingDigest:  binding.BindingDigest,
	}
	for _, target := range binding.Targets {
		document.Targets = append(document.Targets, protocol.PlanScope{Type: target.Type, ID: target.ID})
	}
	for _, step := range binding.Steps {
		document.Steps = append(document.Steps, protocol.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
		})
	}
	return document
}

// roundTrip sends one request and maps the answer onto the adapter vocabulary.
func (c *Client) roundTrip(ctx context.Context, request protocol.Request) (protocol.Response, error) {
	deadline := c.now().Add(c.config.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	dialer := net.Dialer{Timeout: time.Until(deadline)}
	conn, err := dialer.DialContext(ctx, "unix", c.config.SocketPath)
	if err != nil {
		return protocol.Response{}, fmt.Errorf("%w: %w: %w", adapters.ErrCapabilityUnavailable, ErrHelperUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(deadline); err != nil {
		return protocol.Response{}, fmt.Errorf("%w: %w: %w", adapters.ErrCapabilityUnavailable, ErrHelperUnavailable, err)
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return protocol.Response{}, fmt.Errorf("helper client: encode the request: %w", err)
	}
	writeErr := protocol.WriteFrame(conn, payload, protocol.MaxRequestBytes)
	// The answer is read even when the write failed. A helper that refuses at the peer level
	// answers before it reads the request, so closing the connection can surface as a write
	// error on this side while a perfectly valid refusal is waiting to be read.
	frame, readErr := protocol.ReadFrame(conn, protocol.MaxResponseBytes)
	if readErr != nil {
		if writeErr != nil {
			// Neither the request nor an answer survived: the helper never saw a complete
			// frame, so nothing executed.
			return protocol.Response{}, fmt.Errorf(
				"%w: the helper closed the connection without an answer: %w", adapters.ErrOperationRejected, readErr)
		}
		// The request was delivered; the answer was not. The side effect may have landed.
		return protocol.Response{}, fmt.Errorf("%w: read the helper answer: %w", adapters.ErrOperationUncertain, readErr)
	}
	var response protocol.Response
	if err := json.Unmarshal(frame, &response); err != nil {
		return protocol.Response{}, fmt.Errorf("%w: the helper answer is not decodable: %w",
			adapters.ErrOperationUncertain, err)
	}
	if response.RequestID != "" && response.RequestID != request.RequestID {
		return protocol.Response{}, fmt.Errorf("%w: the helper answered a different request",
			adapters.ErrOperationUncertain)
	}
	if err := mapResponse(response); err != nil {
		return response, err
	}
	return response, nil
}

// mapResponse maps one helper answer onto the adapter error vocabulary.
func mapResponse(response protocol.Response) error {
	switch response.Status {
	case protocol.StatusOK:
		return nil
	case protocol.StatusUncertain:
		return helperError(adapters.ErrOperationUncertain, response)
	case protocol.StatusDenied:
		switch response.ReasonCode {
		case protocol.ReasonUnauthorizedCaller, protocol.ReasonUnknownAgent,
			protocol.ReasonSignatureInvalid, protocol.ReasonPermissionDenied:
			return helperError(adapters.ErrPermissionDenied, response)
		case protocol.ReasonCapabilityUnavailable, protocol.ReasonTrustUnavailable:
			return helperError(adapters.ErrCapabilityUnavailable, response)
		case protocol.ReasonTargetNotFound:
			return helperError(adapters.ErrTargetNotFound, response)
		case protocol.ReasonBusy:
			return helperError(adapters.ErrOperationRejected, response)
		default:
			return helperError(adapters.ErrDenied, response)
		}
	case protocol.StatusFailed:
		switch response.ReasonCode {
		case protocol.ReasonTimeout:
			// The helper ran out of time while the host call was in flight.
			return helperError(adapters.ErrOperationUncertain, response)
		case protocol.ReasonPermissionDenied:
			return helperError(adapters.ErrPermissionDenied, response)
		case protocol.ReasonCapabilityUnavailable:
			return helperError(adapters.ErrCapabilityUnavailable, response)
		case protocol.ReasonTargetNotFound:
			return helperError(adapters.ErrTargetNotFound, response)
		default:
			return helperError(adapters.ErrOperationRejected, response)
		}
	default:
		return fmt.Errorf("%w: the helper reported an undeclared status %q",
			adapters.ErrOperationUncertain, response.Status)
	}
}

// helperError wraps a sentinel with the helper's stable reason code and bounded detail.
func helperError(sentinel error, response protocol.Response) error {
	reason := response.ReasonCode
	if reason == "" {
		reason = "unspecified"
	}
	if response.Detail == "" {
		return fmt.Errorf("%w: helper reason %s", sentinel, reason)
	}
	return fmt.Errorf("%w: helper reason %s (%s)", sentinel, reason, protocol.BoundedDetail(response.Detail))
}

// randomNonce returns 32 random bytes as lowercase hex.
func randomNonce() (string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}
