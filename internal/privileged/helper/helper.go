// Package helper implements the privileged side of the restricted helper (Issue #52).
//
// The helper is a separate program that runs with the privilege the Agent deliberately does
// not have. It exposes one Unix socket and one typed catalogue, and it refuses everything
// else:
//
//   - the caller must be the kernel-attested Agent account (SO_PEERCRED) and must sign the
//     request with its pinned identity key;
//   - the operation must be one entry of the catalogue, the target must be syntactically
//     usable, inside the helper's own allowlist and outside the built-in denylist;
//   - the approved Resource identity must be the one the helper derives from the concrete
//     target it resolved itself, so a caller cannot point an approved identity at another
//     object;
//   - the validity window, the single-use nonce and the plan fingerprint are checked, and a
//     mismatched parameter digest is refused;
//   - nothing is executed with a shell, an argv slice from the caller, a path or an
//     environment variable: the request type cannot express them.
//
// Every attempt, including a refusal, is appended to the helper's audit journal before the
// caller gets an answer.
package helper

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// Defaults for a helper that was started without explicit bounds.
const (
	// DefaultSocketMode keeps the socket usable by the helper's group only.
	DefaultSocketMode os.FileMode = 0o660
	// DefaultRequestTimeout bounds reading one request frame.
	DefaultRequestTimeout = 15 * time.Second
	// DefaultOperationTimeout bounds one host call.
	DefaultOperationTimeout = 2 * time.Minute
	// MaxOperationTimeout is the hard ceiling a caller can raise the operation timeout to.
	MaxOperationTimeout = 10 * time.Minute
	// DefaultMaxConcurrent bounds simultaneous host calls.
	DefaultMaxConcurrent = 4
	// maxNonceEntries bounds the replay cache. The cache is pruned by expiry; a request that
	// arrives when the bound is still reached is refused rather than evicting an entry that
	// could then be replayed.
	maxNonceEntries = 8192
)

// Host is the typed host surface the helper is allowed to use.
//
// It is an interface so the policy, authorization and audit paths are testable without a
// privileged runner, a Docker daemon or systemd. The production implementation lives in
// internal/privileged/node and wraps the same fixed adapters the Agent uses.
type Host interface {
	// Observe returns the display name of one concrete target as the helper itself sees it.
	// A container is looked up in the Engine; a systemd unit name is its own identity.
	Observe(ctx context.Context, kind protocol.TargetKind, id string) (string, error)
	// Execute runs exactly one fixed operation against one already-observed target.
	Execute(ctx context.Context, operation protocol.Operation, id string) error
	// Kinds reports which target kinds this host can serve at all.
	Kinds() []protocol.TargetKind
}

// DropinHost is the optional host surface for the protected drop-in operation.
//
// It is separate from Host so an existing helper host that only implements the lifecycle verbs
// keeps compiling and advertising exactly what it serves. A helper that advertises the drop-in
// operation must implement it; the execute path refuses the operation rather than silently naming
// a capability it cannot honour.
type DropinHost interface {
	ApplyDropin(ctx context.Context, unit string, spec protocol.Dropin) (protocol.DropinResult, error)
}

// TrustedKey is one pinned Agent identity key.
//
// The helper never trusts a key carried by a request: the fingerprint must match a configured
// key, and only that key may verify the signature.
type TrustedKey struct {
	// Fingerprint is the non-secret key fingerprint the Agent signs with.
	Fingerprint string
	// PublicKey is the canonical ML-DSA-65 public-key encoding.
	PublicKey []byte
}

// Peer is the kernel-attested identity of the process on the other end of the socket.
type Peer struct {
	UID uint32
	GID uint32
	PID int32
}

// PeerCredentials reports the peer of one accepted Unix connection.
type PeerCredentials interface {
	Peer(conn *net.UnixConn) (Peer, error)
}

// Config configures a Server.
type Config struct {
	// SocketPath is the Unix socket to listen on. Required.
	SocketPath string
	// SocketMode is the socket file mode. Zero uses DefaultSocketMode.
	SocketMode os.FileMode
	// SocketGroup is the group name that receives access to the socket. Empty keeps the
	// helper's own group.
	SocketGroup string
	// AllowedUIDs lists the accounts allowed to connect. Required: an empty list would make
	// the peer-credential check meaningless.
	AllowedUIDs []uint32
	// AgentID and NodeID name the one Agent this helper serves. Required.
	AgentID string
	NodeID  domain.NodeID
	// Keys are the pinned Agent public keys. At least one key must be available, either here or
	// from KeySource.
	Keys []TrustedKey
	// KeySource resolves the pinned keys per request. When set it replaces Keys, so an operator
	// that revokes a key (by removing it from the root-owned file) takes effect on the next
	// call instead of at the next restart. A failing source denies the call.
	KeySource func() ([]TrustedKey, error)
	// AllowedUnits and AllowedContainers are the target allowlists. An empty list disables the
	// corresponding capability.
	AllowedUnits      []string
	AllowedContainers []string
	// DeniedUnits and DeniedContainers extend the built-in protected-target floor. They can
	// never remove it.
	DeniedUnits      []string
	DeniedContainers []string
	// Host executes the fixed operations. Required.
	Host Host
	// Audit records every attempt. Required: an operation the helper cannot record is
	// refused.
	Audit AuditSink
	// Now supplies the current instant. Nil uses the system clock.
	Now func() time.Time
	// RequestTimeout bounds reading one request. Zero uses DefaultRequestTimeout.
	RequestTimeout time.Duration
	// OperationTimeout bounds one host call. Zero uses DefaultOperationTimeout.
	OperationTimeout time.Duration
	// MaxConcurrent bounds simultaneous host calls. Zero uses DefaultMaxConcurrent.
	MaxConcurrent int
	// PeerCredentials reports the accepted connection's peer. Nil uses SO_PEERCRED.
	PeerCredentials PeerCredentials
	// Logger receives structured lines without secrets. Nil discards.
	Logger *slog.Logger
	// Version is the helper build identifier reported by the handshake.
	Version string
}

// Server is one listening helper.
type Server struct {
	config  Config
	policy  *targetPolicy
	keys    map[string][]byte
	audit   AuditSink
	now     func() time.Time
	logger  *slog.Logger
	peer    PeerCredentials
	nonces  *nonceCache
	limit   chan struct{}
	listen  *net.UnixListener
	serveMu sync.Mutex
}

// New validates the configuration and builds the server.
func New(config Config) (*Server, error) {
	switch {
	case config.SocketPath == "":
		return nil, errors.New("helper: a socket path is required")
	case len(config.AllowedUIDs) == 0:
		return nil, errors.New("helper: at least one allowed caller uid is required")
	case config.AgentID == "":
		return nil, errors.New("helper: the served agent id is required")
	case config.NodeID == "":
		return nil, errors.New("helper: the served node id is required")
	case len(config.Keys) == 0 && config.KeySource == nil:
		return nil, errors.New("helper: at least one pinned agent public key is required")
	case config.Host == nil:
		return nil, errors.New("helper: a host adapter is required")
	case config.Audit == nil:
		return nil, errors.New("helper: an audit sink is required")
	}
	keys, err := pinKeys(config.Keys)
	if err != nil {
		return nil, err
	}
	if config.KeySource != nil {
		if _, sourceErr := config.KeySource(); sourceErr != nil {
			return nil, fmt.Errorf("helper: read the pinned key source: %w", sourceErr)
		}
	} else if len(keys) == 0 {
		return nil, errors.New("helper: at least one pinned agent public key is required")
	}
	policy, err := newTargetPolicy(config.AllowedUnits, config.AllowedContainers,
		config.DeniedUnits, config.DeniedContainers)
	if err != nil {
		return nil, err
	}
	if config.SocketMode == 0 {
		config.SocketMode = DefaultSocketMode
	}
	if config.SocketMode.Perm()&0o007 != 0 {
		return nil, fmt.Errorf("helper: socket mode %#o would allow other users to connect", config.SocketMode.Perm())
	}
	if config.SocketGroup != "" {
		if _, err := lookupGroupID(config.SocketGroup); err != nil {
			return nil, err
		}
	}
	if config.Now == nil {
		config.Now = func() time.Time { return time.Now().UTC() }
	}
	if config.RequestTimeout <= 0 {
		config.RequestTimeout = DefaultRequestTimeout
	}
	if config.OperationTimeout <= 0 {
		config.OperationTimeout = DefaultOperationTimeout
	}
	if config.OperationTimeout > MaxOperationTimeout {
		return nil, fmt.Errorf("helper: operation timeout %s exceeds %s", config.OperationTimeout, MaxOperationTimeout)
	}
	if config.MaxConcurrent <= 0 {
		config.MaxConcurrent = DefaultMaxConcurrent
	}
	if config.PeerCredentials == nil {
		config.PeerCredentials = peerCredentials{}
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.Version == "" {
		config.Version = "dev"
	}
	return &Server{
		config: config,
		policy: policy,
		keys:   keys,
		audit:  config.Audit,
		now:    config.Now,
		logger: config.Logger,
		peer:   config.PeerCredentials,
		nonces: newNonceCache(config.Now, maxNonceEntries),
		limit:  make(chan struct{}, config.MaxConcurrent),
	}, nil
}

// Capabilities reports the catalogued operations this helper currently serves.
//
// A kind the host cannot serve is not advertised even when its allowlist exists: advertising
// it would hand the Agent work this helper must then refuse.
func (s *Server) Capabilities() []protocol.Capability {
	enabled := s.policy.enabled()
	for kind, allowed := range enabled {
		if !allowed || !containsKind(s.config.Host.Kinds(), kind) {
			delete(enabled, kind)
		}
	}
	capabilities := protocol.CapabilitiesFor(enabled)
	_, hasDropin := s.config.Host.(DropinHost)
	if !hasDropin {
		filtered := capabilities[:0]
		for _, capability := range capabilities {
			if capability.Operation != domain.OperationSystemdDropinApply {
				filtered = append(filtered, capability)
			}
		}
		capabilities = filtered
	}
	return capabilities
}

// Listen binds the Unix socket.
//
// It refuses a non-socket at the path (never unlinks a file it did not create), refuses a live
// helper, and removes a stale socket left by a crashed process. The socket is then restricted
// to the configured mode and group.
func (s *Server) Listen() error {
	path := s.config.SocketPath
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("helper: create the socket directory: %w", err)
	}
	if info, err := os.Stat(directory); err == nil && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("helper: socket directory %s is writable by group or others", directory)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("helper: %s exists and is not a socket", path)
		}
		conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return fmt.Errorf("helper: another helper is already listening on %s", path)
		}
		if removeErr := os.Remove(path); removeErr != nil {
			return fmt.Errorf("helper: remove the stale socket: %w", removeErr)
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return fmt.Errorf("helper: listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, s.config.SocketMode.Perm()); err != nil {
		_ = listener.Close()
		return fmt.Errorf("helper: restrict the socket mode: %w", err)
	}
	if s.config.SocketGroup != "" {
		gid, err := lookupGroupID(s.config.SocketGroup)
		if err != nil {
			_ = listener.Close()
			return err
		}
		if err := os.Chown(path, -1, gid); err != nil {
			_ = listener.Close()
			return fmt.Errorf("helper: set the socket group: %w", err)
		}
	}
	s.serveMu.Lock()
	s.listen = listener
	s.serveMu.Unlock()
	return nil
}

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	s.serveMu.Lock()
	listener := s.listen
	s.serveMu.Unlock()
	if listener == nil {
		return errors.New("helper: Listen must be called before Serve")
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		_ = listener.Close()
	}()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			select {
			case <-ctx.Done():
				<-stopped
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// A transient accept failure (for example EMFILE) must not stop the helper: a
			// helper that exits on the first resource error takes the capability down with it.
			s.logger.Warn("helper: accept failed", slog.String("error", err.Error()))
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go s.handle(ctx, conn)
	}
}

// Close closes the listener and removes the socket.
func (s *Server) Close() error {
	s.serveMu.Lock()
	listener := s.listen
	s.listen = nil
	s.serveMu.Unlock()
	if listener == nil {
		return nil
	}
	return listener.Close()
}

// handle serves exactly one request on one connection.
func (s *Server) handle(parent context.Context, conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	now := s.now()
	record := AuditRecord{
		OccurredAt:    now.Format(time.RFC3339Nano),
		HelperVersion: s.config.Version,
		Phase:         "result",
	}
	auditID, err := idgen.UUID()
	if err != nil {
		auditID = "audit-unavailable"
	}
	record.AuditID = auditID

	peer, err := s.peer.Peer(conn)
	if err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonUnauthorizedCaller
		record.Detail = protocol.BoundedDetail("peer credentials are unavailable: " + err.Error())
		s.recordAndRespond(context.Background(), conn, record, protocol.Response{
			Version:    protocol.Version,
			Status:     protocol.StatusDenied,
			ReasonCode: protocol.ReasonUnauthorizedCaller,
			Detail:     "the helper could not identify the caller",
			AuditID:    auditID,
		})
		return
	}
	record.PeerUID = peer.UID
	record.PeerGID = peer.GID
	record.PeerPID = peer.PID

	if err := s.callerAllowed(peer); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonUnauthorizedCaller
		record.Detail = protocol.BoundedDetail(err.Error())
		s.recordAndRespond(context.Background(), conn, record, protocol.Response{
			Version:    protocol.Version,
			Status:     protocol.StatusDenied,
			ReasonCode: protocol.ReasonUnauthorizedCaller,
			Detail:     "the caller account is not authorized for this helper",
			AuditID:    auditID,
		})
		return
	}

	if err := conn.SetReadDeadline(now.Add(s.config.RequestTimeout)); err != nil {
		s.logger.Warn("helper: set the request deadline", slog.String("error", err.Error()))
	}
	frame, err := protocol.ReadFrame(conn, protocol.MaxRequestBytes)
	if err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonMalformed
		record.Detail = protocol.BoundedDetail("request frame: " + err.Error())
		s.recordAndRespond(context.Background(), conn, record, protocol.Response{
			Version:    protocol.Version,
			Status:     protocol.StatusDenied,
			ReasonCode: protocol.ReasonMalformed,
			Detail:     "the request frame is not usable",
			AuditID:    auditID,
		})
		return
	}
	var request protocol.Request
	if err := protocol.DecodeStrict(frame, &request); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonMalformed
		record.Detail = protocol.BoundedDetail("request decode: " + err.Error())
		s.recordAndRespond(context.Background(), conn, record, protocol.Response{
			Version:    protocol.Version,
			Status:     protocol.StatusDenied,
			ReasonCode: protocol.ReasonMalformed,
			Detail:     "the request is not a well-formed helper invocation",
			AuditID:    auditID,
		})
		return
	}
	fillRecord(&record, request, auditID)
	response := s.process(parent, request, &record)
	response.AuditID = auditID
	response.RequestID = request.RequestID
	if response.Version == 0 {
		response.Version = protocol.Version
	}
	s.recordAndRespond(parent, conn, record, response)
}

// process authorizes and executes one decoded request, filling the audit record.
func (s *Server) process(parent context.Context, request protocol.Request, record *AuditRecord) protocol.Response {
	now := s.now()
	if err := request.Validate(now); err != nil {
		return s.refuse(record, err, protocol.StatusDenied)
	}
	if request.AgentID != s.config.AgentID || request.NodeID != s.config.NodeID {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonUnknownAgent
		record.Detail = protocol.BoundedDetail("the request names an identity this helper does not serve")
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonUnknownAgent, Detail: record.Detail}
	}
	keys, keyErr := s.resolveKeys()
	if keyErr != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonFor(keyErr)
		record.Detail = protocol.BoundedDetail(keyErr.Error())
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: record.ReasonCode, Detail: "the helper cannot trust any caller right now"}
	}
	if err := verifySignature(request, keys); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonSignatureInvalid
		record.Detail = protocol.BoundedDetail(err.Error())
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonSignatureInvalid, Detail: "the request signature is not valid"}
	}
	if err := request.VerifyPlanBinding(); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonFor(err)
		record.Detail = protocol.BoundedDetail(err.Error())
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: record.ReasonCode, Detail: "the approved plan fingerprint does not cover this request"}
	}
	if err := request.VerifyConfirmationBinding(); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonFor(err)
		record.Detail = protocol.BoundedDetail(err.Error())
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: record.ReasonCode, Detail: "the write confirmation does not bind this request"}
	}
	if err := s.nonces.reserve(request.Nonce, request.ExpiresAtTime()); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonFor(err)
		record.Detail = protocol.BoundedDetail(err.Error())
		status := protocol.StatusDenied
		if errors.Is(err, protocol.ErrBusy) {
			status = protocol.StatusFailed
		}
		return protocol.Response{Version: protocol.Version, Status: status,
			ReasonCode: record.ReasonCode, Detail: "the request nonce is not usable"}
	}

	if request.Operation == protocol.DescribeOperation {
		record.Outcome = protocol.StatusOK
		return protocol.Response{
			Version:         protocol.Version,
			Status:          protocol.StatusOK,
			Capabilities:    s.Capabilities(),
			ProtocolVersion: protocol.Version,
			HelperVersion:   s.config.Version,
		}
	}

	operation, ok := protocol.OperationFor(request.Operation)
	if !ok {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonOperationNotAllowed
		record.Detail = protocol.BoundedDetail("the operation is not in the helper catalogue")
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonOperationNotAllowed, Detail: record.Detail}
	}
	if operation.Kind != request.Target.Kind {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonTargetInvalid
		record.Detail = protocol.BoundedDetail("the target kind does not match the operation")
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonTargetInvalid, Detail: record.Detail}
	}

	// The approved Resource identity must be the one the helper derives from the concrete
	// object. This is what stops an approved identity from being pointed at another object.
	derived := deriveResourceID(s.config.NodeID, request.Target)
	record.ResourceID = derived
	if derived != request.Target.ResourceID {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonBindingMismatch
		record.Detail = protocol.BoundedDetail(
			fmt.Sprintf("the target derives %s, the request approved %s", derived, request.Target.ResourceID))
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonBindingMismatch, Detail: "the approved identity does not describe this target"}
	}
	if !containsKind(s.config.Host.Kinds(), operation.Kind) {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonCapabilityUnavailable
		record.Detail = protocol.BoundedDetail("this helper has no adapter for the operation")
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonCapabilityUnavailable, Detail: record.Detail}
	}
	observeCtx, cancel := context.WithTimeout(parent, s.config.OperationTimeout)
	name, err := s.config.Host.Observe(observeCtx, operation.Kind, request.Target.ID)
	cancel()
	if err != nil {
		return s.hostFailure(record, err, "the target could not be resolved")
	}
	record.TargetName = name
	if err := s.policy.permits(operation.Kind, name); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonFor(err)
		record.Detail = protocol.BoundedDetail(err.Error())
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: record.ReasonCode, Detail: protocol.BoundedDetail(err.Error())}
	}

	select {
	case s.limit <- struct{}{}:
		defer func() { <-s.limit }()
	default:
		record.Outcome = protocol.StatusFailed
		record.ReasonCode = protocol.ReasonBusy
		record.Detail = protocol.BoundedDetail("the helper is at its concurrency bound")
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusFailed,
			ReasonCode: protocol.ReasonBusy, Detail: "the helper is busy; nothing was executed"}
	}

	if err := s.audit.reserveInvocation(record.NonceDigest, request.ExpiresAtTime(), s.now()); err != nil {
		if errors.Is(err, protocol.ErrBusy) {
			return s.refuse(record, err, protocol.StatusFailed)
		}
		return s.refuse(record, err, protocol.StatusDenied)
	}
	if err := s.audit.reserveConfirmation(request.ConfirmationID, request.ConfirmationBindingDigest,
		request.ConfirmationExpiresAtTime(), s.now()); err != nil {
		if errors.Is(err, protocol.ErrBusy) {
			return s.refuse(record, err, protocol.StatusFailed)
		}
		return s.refuse(record, err, protocol.StatusDenied)
	}
	// Re-check both windows after the observation and before the accepted record: a confirmation
	// that expired while the target was observed must never reach the host call.
	if err := request.Validate(s.now()); err != nil {
		return s.refuse(record, err, protocol.StatusDenied)
	}

	// Record the accepted decision before the host call. An operation the helper cannot record
	// is refused: no privileged side effect may happen without a durable trace.
	accepted := *record
	accepted.Phase = "accepted"
	accepted.Outcome = protocol.StatusOK
	if err := s.audit.Record(parent, accepted); err != nil {
		record.Outcome = protocol.StatusDenied
		record.ReasonCode = protocol.ReasonAuditUnavailable
		record.Detail = protocol.BoundedDetail(err.Error())
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusDenied,
			ReasonCode: protocol.ReasonAuditUnavailable, Detail: "the helper could not record the operation"}
	}

	if request.Dropin != nil {
		record.DropinName = request.Dropin.Name
		record.BeforeSHA256 = request.Dropin.Before
		record.AfterSHA256 = request.Dropin.Revision
	}
	started := s.now()
	// Observation and durable writes may have exhausted the signed window.
	if err := request.Validate(started); err != nil {
		return s.refuse(record, err, protocol.StatusDenied)
	}
	executeCtx, cancelExecute := context.WithTimeout(parent, s.config.OperationTimeout)
	var result protocol.DropinResult
	if request.Operation == domain.OperationSystemdDropinApply {
		host, ok := s.config.Host.(DropinHost)
		if !ok {
			cancelExecute()
			record.Outcome = protocol.StatusFailed
			record.ReasonCode = protocol.ReasonCapabilityUnavailable
			record.Detail = protocol.BoundedDetail("this helper has no drop-in host adapter")
			return protocol.Response{Version: protocol.Version, Status: protocol.StatusFailed,
				ReasonCode: protocol.ReasonCapabilityUnavailable, Detail: "this helper has no drop-in host adapter"}
		}
		result, err = host.ApplyDropin(executeCtx, request.Target.ID, *request.Dropin)
		cancelExecute()
		record.DurationMillis = s.now().Sub(started).Milliseconds()
		record.BeforeSHA256 = result.BeforeSHA256
		record.AfterSHA256 = result.AfterSHA256
		record.DropinPath = result.Path
		if err != nil {
			response := s.hostFailure(record, err, "the host rejected the drop-in")
			response.Dropin = &result
			return response
		}
		record.Outcome = protocol.StatusOK
		return protocol.Response{Version: protocol.Version, Status: protocol.StatusOK,
			Dropin: &result}
	}
	err = s.config.Host.Execute(executeCtx, operation, request.Target.ID)
	cancelExecute()
	record.DurationMillis = s.now().Sub(started).Milliseconds()

	if err != nil {
		return s.hostFailure(record, err, "the host rejected the operation")
	}
	record.Outcome = protocol.StatusOK
	return protocol.Response{Version: protocol.Version, Status: protocol.StatusOK}
}

// refuse records a validation refusal and returns its response.
func (s *Server) refuse(record *AuditRecord, err error, status string) protocol.Response {
	record.Outcome = status
	record.ReasonCode = protocol.ReasonFor(err)
	if record.ReasonCode == protocol.ReasonInternalError {
		// A document that fails validation with an unmapped error is malformed, not a bug:
		// the reason code is what an operator acts on.
		record.ReasonCode = protocol.ReasonMalformed
	}
	record.Detail = protocol.BoundedDetail(err.Error())
	return protocol.Response{Version: protocol.Version, Status: status,
		ReasonCode: record.ReasonCode, Detail: protocol.BoundedDetail(err.Error())}
}

// hostFailure maps one host error onto the response vocabulary.
//
// The distinction that matters is definite versus uncertain: an unrecognized host error is a
// failure, a timeout or an explicitly uncertain result is reported as uncertain, and the
// caller must then report an unknown outcome rather than retry.
func (s *Server) hostFailure(record *AuditRecord, err error, detail string) protocol.Response {
	switch {
	case errors.Is(err, protocol.ErrTargetNotFound):
		record.Outcome = protocol.StatusFailed
		record.ReasonCode = protocol.ReasonTargetNotFound
	case errors.Is(err, protocol.ErrCapabilityUnavailable):
		record.Outcome = protocol.StatusFailed
		record.ReasonCode = protocol.ReasonCapabilityUnavailable
	case errors.Is(err, context.DeadlineExceeded):
		record.Outcome = protocol.StatusUncertain
		record.ReasonCode = protocol.ReasonTimeout
	case errors.Is(err, context.Canceled):
		record.Outcome = protocol.StatusUncertain
		record.ReasonCode = protocol.ReasonTimeout
	case errors.Is(err, ErrHostUncertain):
		record.Outcome = protocol.StatusUncertain
		record.ReasonCode = protocol.ReasonExecutionFailed
	case errors.Is(err, ErrHostRolledBack):
		record.Outcome = protocol.StatusFailed
		record.ReasonCode = protocol.ReasonDropinRolledBack
	case errors.Is(err, ErrHostPermissionDenied):
		record.Outcome = protocol.StatusFailed
		record.ReasonCode = protocol.ReasonPermissionDenied
	default:
		record.Outcome = protocol.StatusFailed
		record.ReasonCode = protocol.ReasonExecutionFailed
	}
	record.Detail = protocol.BoundedDetail(err.Error())
	return protocol.Response{Version: protocol.Version, Status: record.Outcome,
		ReasonCode: record.ReasonCode, Detail: detail}
}

// callerAllowed reports whether the peer account may use this helper.
func (s *Server) callerAllowed(peer Peer) error {
	for _, uid := range s.config.AllowedUIDs {
		if uid == peer.UID {
			return nil
		}
	}
	return fmt.Errorf("helper: uid %d is not an authorized caller", peer.UID)
}

// resolveKeys returns the pinned keys this request may be verified against.
//
// A configured source is consulted per request, so a revocation (removing a key from the
// root-owned file) is effective on the next call. The static set is used when no source exists.
func (s *Server) resolveKeys() (map[string][]byte, error) {
	if s.config.KeySource == nil {
		return s.keys, nil
	}
	trusted, err := s.config.KeySource()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", protocol.ErrTrustUnavailable, err)
	}
	keys, err := pinKeys(trusted)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", protocol.ErrTrustUnavailable, err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no pinned key is currently trusted", protocol.ErrTrustUnavailable)
	}
	return keys, nil
}

// pinKeys validates and indexes one key set.
func pinKeys(trusted []TrustedKey) (map[string][]byte, error) {
	keys := make(map[string][]byte, len(trusted))
	for _, key := range trusted {
		fingerprint, encoding, err := pinKey(key)
		if err != nil {
			return nil, err
		}
		if _, duplicate := keys[fingerprint]; duplicate {
			continue
		}
		keys[fingerprint] = encoding
	}
	return keys, nil
}

// verifySignature verifies the pinned key and the ML-DSA signature over the canonical bytes.
func verifySignature(request protocol.Request, keys map[string][]byte) error {
	publicKey, pinned := keys[request.KeyFingerprint]
	if !pinned {
		return errors.New("the key fingerprint is not pinned by this helper")
	}
	canonical, err := request.Canonical()
	if err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(request.Signature)
	if err != nil {
		return fmt.Errorf("the signature is not base64url: %w", err)
	}
	if err := identity.VerifyPurpose(publicKey, canonical, signature, protocol.SigningContext); err != nil {
		return fmt.Errorf("the signature does not verify against the pinned key: %w", err)
	}
	return nil
}

// recordAndRespond appends the audit record and writes the response.
//
// The response is written even when the audit write fails: the caller must learn the outcome,
// and the record's own failure is logged. The reverse case — executing without a record — is
// refused earlier.
func (s *Server) recordAndRespond(ctx context.Context, conn *net.UnixConn, record AuditRecord, response protocol.Response) {
	record.ReasonCode = response.ReasonCode
	if response.Status != "" {
		record.Outcome = response.Status
	}
	if response.Detail != "" && record.Detail == "" {
		record.Detail = protocol.BoundedDetail(response.Detail)
	}
	if response.AuditID != "" {
		record.AuditID = response.AuditID
	}
	if err := s.audit.Record(ctx, record); err != nil {
		s.logger.Error("helper: the audit journal rejected a record",
			slog.String("request_id", record.RequestID),
			slog.String("outcome", record.Outcome),
			slog.String("error", err.Error()))
	}
	payload, err := json.Marshal(response)
	if err != nil {
		s.logger.Error("helper: encode the response", slog.String("error", err.Error()))
		return
	}
	if err := conn.SetWriteDeadline(s.now().Add(s.config.RequestTimeout)); err != nil {
		s.logger.Warn("helper: set the response deadline", slog.String("error", err.Error()))
	}
	if err := protocol.WriteFrame(conn, payload, protocol.MaxResponseBytes); err != nil {
		s.logger.Warn("helper: write the response", slog.String("error", err.Error()))
	}
}

// fillRecord copies the signed request's audit fields into the record.
func fillRecord(record *AuditRecord, request protocol.Request, auditID string) {
	record.AuditID = auditID
	record.RequestID = request.RequestID
	record.TaskID = request.TaskID
	record.StepID = request.StepID
	record.Attempt = request.Attempt
	record.SubOperation = request.SubOperation
	record.ConfirmationID = request.ConfirmationID
	record.ConfirmationBindingDigest = request.ConfirmationBindingDigest
	record.ConfirmationExpiresAt = request.ConfirmationExpiresAt
	record.PlanFingerprint = request.PlanFingerprint
	record.PlanBindingDigest = request.Plan.PlanBindingDigest
	record.ImpactDigest = request.Plan.ImpactDigest
	record.ImpactGraphVersion = request.Plan.ImpactGraphVersion
	record.ParametersHash = request.ParametersHash
	record.AgentID = request.AgentID
	record.NodeID = request.NodeID
	record.KeyID = request.KeyFingerprint
	record.Operation = request.Operation
	record.TargetKind = string(request.Target.Kind)
	record.TargetID = request.Target.ID
	record.ResourceID = request.Target.ResourceID
	nonce := sha256.Sum256([]byte(request.Nonce))
	record.NonceDigest = hex.EncodeToString(nonce[:])
	if canonical, err := request.Canonical(); err == nil {
		record.RequestHash = protocol.Digest(canonical)
	}
}

// deriveResourceID reproduces the collector's stable identity for one concrete target.
func deriveResourceID(nodeID domain.NodeID, target protocol.Target) string {
	switch target.Kind {
	case protocol.TargetKindContainer:
		return resourceid.Container(nodeID, target.ID)
	case protocol.TargetKindSystemdUnit:
		return resourceid.Unit(nodeID, target.ID)
	default:
		return ""
	}
}

// containsKind reports whether the host can serve one kind.
func containsKind(kinds []protocol.TargetKind, kind protocol.TargetKind) bool {
	for _, candidate := range kinds {
		if candidate == kind {
			return true
		}
	}
	return false
}

// pinKey validates one configured trust anchor and returns its canonical fingerprint.
func pinKey(key TrustedKey) (string, []byte, error) {
	encoding, err := identity.MLDSA65Provider{}.ParsePublicKey(key.PublicKey)
	if err != nil {
		return "", nil, fmt.Errorf("helper: a pinned key is not a valid ML-DSA-65 public key: %w", err)
	}
	fingerprint, err := identity.FingerprintBytes(encoding)
	if err != nil {
		return "", nil, fmt.Errorf("helper: compute a pinned key fingerprint: %w", err)
	}
	if key.Fingerprint != "" && key.Fingerprint != fingerprint {
		return "", nil, fmt.Errorf("helper: pinned key fingerprint %q does not match the key (%s)",
			key.Fingerprint, fingerprint)
	}
	return fingerprint, encoding, nil
}

// lookupGroupID resolves a group name to its numeric id.
func lookupGroupID(name string) (int, error) {
	group, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("helper: look up the socket group %q: %w", name, err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return 0, fmt.Errorf("helper: parse the socket group id: %w", err)
	}
	return gid, nil
}

// nonceCache is the bounded single-use nonce set.
type nonceCache struct {
	mu       sync.Mutex
	entries  map[string]time.Time
	capacity int
	now      func() time.Time
}

// newNonceCache builds an empty cache.
func newNonceCache(now func() time.Time, capacity int) *nonceCache {
	return &nonceCache{entries: make(map[string]time.Time), capacity: capacity, now: now}
}

// reserve marks one nonce as used until its authorization expires.
//
// A full cache refuses the request instead of evicting: evicting an unexpired nonce would
// reopen the replay window it exists to close.
func (c *nonceCache) reserve(nonce string, expires time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for key, expiry := range c.entries {
		if now.After(expiry.Add(protocol.MaxClockSkew)) {
			delete(c.entries, key)
		}
	}
	if _, seen := c.entries[nonce]; seen {
		return fmt.Errorf("%w: the nonce was already accepted", protocol.ErrNonceReplayed)
	}
	if len(c.entries) >= c.capacity {
		return fmt.Errorf("%w: the replay cache is full", protocol.ErrBusy)
	}
	c.entries[nonce] = expires
	return nil
}

// Host error vocabulary. The node executor maps the fixed adapters onto these sentinels, and
// the server maps them onto the response reason codes.
var (
	// ErrHostUncertain reports a failure whose side effect may have landed.
	ErrHostUncertain = errors.New("the host operation outcome is uncertain")
	// ErrHostPermissionDenied reports the helper's own account being refused by the host.
	ErrHostPermissionDenied = errors.New("the helper account may not perform this operation")
	// ErrHostRolledBack reports a drop-in that failed after the first write and was restored to
	// its previous version. It is a definite failure, not an uncertain outcome: the caller must
	// report a rolled-back drop-in, never retry the content blindly.
	ErrHostRolledBack = errors.New("the host operation failed and was rolled back")
)
