// Package logs implements bounded log access for Issue #19.
//
// The Agent observes and reads host logs; this package authorizes, bounds, redacts and audits
// the exchange. A query is an interactive read with a hard line, byte, time-window and lease
// bound, not a collection stream: no log content is written to SQLite. The only persisted
// state is the registered-file allowlist, which is configuration rather than content.
package logs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Stable actions recorded in the audit chain.
const (
	actionLogQuery        = "logs.query"
	actionLogStream       = "logs.stream"
	actionLogSourceCreate = "logs.source_created"
	actionLogSourceDelete = "logs.source_deleted"
)

// Config configures the service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Audit records every read and registration change. It is required: a log read that
	// cannot be audited must not be returned.
	Audit AuditRecorder
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	Logger *slog.Logger

	// MaxLines, MaxBytes and MaxWindow tighten the domain ceilings. Zero uses the domain
	// constants. A value above the domain ceiling is clamped, never widened.
	MaxLines  int
	MaxBytes  int
	MaxWindow time.Duration
	// QueryTimeout is how long a synchronous query waits for the Agent. Zero uses 15s.
	QueryTimeout time.Duration
	// Lease is how long an Agent may hold a request without a chunk. Zero uses the domain
	// constant.
	Lease time.Duration
	// RequestMax, PerAgentMax, StreamsPerPrincipal and QueriesPerPrincipal bound concurrency.
	RequestMax          int
	PerAgentMax         int
	StreamsPerPrincipal int
	QueriesPerPrincipal int
}

// AuditRecorder is the narrow audit port. app.AuditService satisfies it.
type AuditRecorder interface {
	Record(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Service implements app.LogService.
type Service struct {
	store    persistence.Store
	audit    AuditRecorder
	clock    domain.Clock
	newID    func() (string, error)
	logger   *slog.Logger
	scrubber *scrubber
	relay    *relay

	maxLines     int
	maxBytes     int
	maxWindow    time.Duration
	queryTimeout time.Duration

	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

var _ app.LogService = (*Service)(nil)

// New validates the configuration and starts the request sweeper.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("logs: store is required")
	}
	if config.Audit == nil {
		return nil, errors.New("logs: audit recorder is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}

	maxLines := domain.MaxLogLines
	if config.MaxLines > 0 && config.MaxLines < maxLines {
		maxLines = config.MaxLines
	}
	maxBytes := domain.MaxLogBytes
	if config.MaxBytes > 0 && config.MaxBytes < maxBytes {
		maxBytes = config.MaxBytes
	}
	maxWindow := domain.MaxLogWindow
	if config.MaxWindow > 0 && config.MaxWindow < maxWindow {
		maxWindow = config.MaxWindow
	}
	queryTimeout := config.QueryTimeout
	if queryTimeout <= 0 {
		queryTimeout = 15 * time.Second
	}
	lease := config.Lease
	if lease <= 0 {
		lease = domain.LogRequestLease
	}
	requestMax := config.RequestMax
	if requestMax <= 0 {
		requestMax = domain.MaxLogRequests
	}
	perAgent := config.PerAgentMax
	if perAgent <= 0 {
		perAgent = domain.MaxLogRequestsPerAgent
	}
	streams := config.StreamsPerPrincipal
	if streams <= 0 {
		streams = domain.MaxLogStreamsPerPrincipal
	}
	queries := config.QueriesPerPrincipal
	if queries <= 0 {
		queries = domain.MaxLogQueriesPerPrincipal
	}

	service := &Service{
		store:         config.Store,
		audit:         config.Audit,
		clock:         config.Clock,
		newID:         config.NewID,
		logger:        config.Logger,
		scrubber:      newScrubber(),
		maxLines:      maxLines,
		maxBytes:      maxBytes,
		maxWindow:    maxWindow,
		queryTimeout: queryTimeout,
		relay: newRelay(requestMax, perAgent, streams, queries,
			lease, domain.MaxLogStreamDuration, queryTimeout+5*time.Second),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	go service.sweepLoop()
	return service, nil
}

// Close stops the sweeper. It is safe to call more than once.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.stop)
		<-s.done
	})
}

// sweepLoop expires requests whose lease or deadline passed. It is the backstop for an Agent
// that claimed work and then died: a query would otherwise hold its quota until the caller's
// timeout, and a quiet stream would hold a slot until its maximum lifetime.
func (s *Service) sweepLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.relay.sweep(s.now())
		}
	}
}

func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// Query returns one bounded, redacted excerpt.
func (s *Service) Query(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	input app.LogQueryInput) (domain.LogResult, error) {
	if err := requireRead(actor); err != nil {
		return domain.LogResult{}, err
	}
	node, err := s.resolveNode(ctx, actor, nodeID)
	if err != nil {
		return domain.LogResult{}, err
	}
	if err := requireHumanOrService(actor, "a log query is made by a user"); err != nil {
		return domain.LogResult{}, err
	}
	query, err := s.normalize(ctx, node, input, false)
	if err != nil {
		return domain.LogResult{}, err
	}
	agent, err := s.agentForNode(ctx, node, contract.AgentCapabilityKindLogQuery)
	if err != nil {
		return domain.LogResult{}, err
	}
	request, err := s.relay.create(actor.Principal.ID, agent.ID, node.ID, query.Source, query.Target,
		query.Lines, query.MaxBytes, query.EffectiveSince, query.EffectiveUntil, false, s.now())
	if err != nil {
		if errors.Is(err, errTooMany) {
			return domain.LogResult{}, rateLimited("too many concurrent log queries for this account")
		}
		return domain.LogResult{}, fmt.Errorf("logs: create query: %w", err)
	}

	start := s.now()
	waitErr := s.relay.wait(ctx, request, s.queryTimeout)
	end := s.now()
	if waitErr != nil {
		if auditErr := s.recordAudit(ctx, actor, node, actionLogQuery, contract.AuditOutcomeFailure, map[string]any{
			"source":      string(query.Source),
			"target":      query.Target,
			"reason":      auditReason(waitErr),
			"duration_ms": end.Sub(start).Milliseconds(),
		}); auditErr != nil {
			s.logger.Warn("failed log-query audit could not be recorded", slog.String("error", auditErr.Error()))
		}
		if errors.Is(waitErr, errRequestTimeout) {
			return domain.LogResult{}, unavailable("the node's Agent did not answer before the log deadline")
		}
		if errors.Is(waitErr, context.Canceled) || errors.Is(waitErr, context.DeadlineExceeded) {
			return domain.LogResult{}, waitErr
		}
		return domain.LogResult{}, unavailable("the log request could not be completed")
	}

	result := domain.LogResult{
		NodeID:    node.ID,
		Source:    query.Source,
		Target:    query.Target,
		Lines:     append([]domain.LogLine(nil), request.stored...),
		Truncated: request.truncated,
		Bytes:     request.byteCount,
		StartedAt: start,
		EndedAt:   end,
	}
	if err := s.recordAudit(ctx, actor, node, actionLogQuery, contract.AuditOutcomeSuccess, map[string]any{
		"source":      string(query.Source),
		"target":      query.Target,
		"line_count":  len(result.Lines),
		"byte_count":  result.Bytes,
		"truncated":   result.Truncated,
		"duration_ms": end.Sub(start).Milliseconds(),
	}); err != nil {
		// A log read is security-relevant evidence. Returning content that was not audited
		// would make the audit trail optional, so the read fails closed.
		return domain.LogResult{}, err
	}
	return result, nil
}

// Stream opens one live bounded stream.
func (s *Service) Stream(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	input app.LogQueryInput) (app.LogStream, error) {
	if err := requireRead(actor); err != nil {
		return nil, err
	}
	node, err := s.resolveNode(ctx, actor, nodeID)
	if err != nil {
		return nil, err
	}
	if err := requireHumanOrService(actor, "a log stream is opened by a user"); err != nil {
		return nil, err
	}
	query, err := s.normalize(ctx, node, input, true)
	if err != nil {
		return nil, err
	}
	agent, err := s.agentForNode(ctx, node, contract.AgentCapabilityKindLogStream)
	if err != nil {
		return nil, err
	}
	request, err := s.relay.create(actor.Principal.ID, agent.ID, node.ID, query.Source, query.Target,
		query.Lines, query.MaxBytes, query.EffectiveSince, query.EffectiveUntil, true, s.now())
	if err != nil {
		if errors.Is(err, errTooMany) {
			return nil, rateLimited("too many concurrent log streams for this account")
		}
		return nil, fmt.Errorf("logs: create stream: %w", err)
	}
	handle := &stream{relay: s.relay, request: request}

	// Opening a stream is the audited read event. The line count and final reason are not
	// known yet; the event records who opened which node's log and when, which is the
	// security question an audit must answer. A close does not rewrite the event.
	if err := s.recordAudit(ctx, actor, node, actionLogStream, contract.AuditOutcomeSuccess, map[string]any{
		"source":    string(query.Source),
		"target":    query.Target,
		"follow":    true,
		"lease_sec": int64(domain.MaxLogStreamDuration / time.Second),
	}); err != nil {
		handle.Close()
		return nil, err
	}
	return handle, nil
}

// ListSources returns the registered file sources of one node.
func (s *Service) ListSources(ctx context.Context, actor app.Actor, nodeID domain.NodeID) ([]domain.LogSource, error) {
	if err := requireRead(actor); err != nil {
		return nil, err
	}
	node, err := s.resolveNode(ctx, actor, nodeID)
	if err != nil {
		return nil, err
	}
	sources, err := s.store.Logs().ListLogSources(ctx, node.ID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return sources, nil
}

// CreateSource registers one file path.
func (s *Service) CreateSource(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	input app.LogSourceCreateInput) (app.IdempotentResult[domain.LogSource], error) {
	if err := requireWrite(actor); err != nil {
		return app.IdempotentResult[domain.LogSource]{}, err
	}
	node, err := s.resolveNode(ctx, actor, nodeID)
	if err != nil {
		return app.IdempotentResult[domain.LogSource]{}, err
	}
	if err := requireHumanOrService(actor, "only a user can register a log source"); err != nil {
		return app.IdempotentResult[domain.LogSource]{}, err
	}
	if strings.TrimSpace(input.IdempotencyKey) == "" {
		return app.IdempotentResult[domain.LogSource]{}, app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required")
	}
	kind := contract.LogSourceKind(input.Kind)
	if kind != contract.LogSourceKindFile {
		return app.IdempotentResult[domain.LogSource]{}, invalid("only a file source can be registered")
	}
	target := strings.TrimSpace(input.Target)
	if err := domain.ValidateLogTarget(kind, target); err != nil {
		return app.IdempotentResult[domain.LogSource]{}, invalid(err.Error())
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" {
		displayName = path.Base(target)
	}
	if len(displayName) > 128 {
		return app.IdempotentResult[domain.LogSource]{}, invalid("the display name exceeds 128 characters")
	}

	existing, findErr := s.store.Logs().FindLogSourceByTarget(ctx, node.ID, target)
	if findErr == nil {
		if existing.DisplayName != "" && existing.DisplayName != displayName {
			return app.IdempotentResult[domain.LogSource]{}, app.NewAuthError(app.AuthCodeIdempotencyConflict,
				"the same path is already registered with a different display name")
		}
		return app.IdempotentResult[domain.LogSource]{Value: existing, Replayed: true}, nil
	}
	if !errors.Is(findErr, persistence.ErrNotFound) {
		return app.IdempotentResult[domain.LogSource]{}, mapStoreError(findErr)
	}

	id, err := s.newID()
	if err != nil {
		return app.IdempotentResult[domain.LogSource]{}, fmt.Errorf("logs: generate source id: %w", err)
	}
	source := domain.LogSource{
		ID:          id,
		NodeID:      node.ID,
		Kind:        kind,
		Target:      target,
		DisplayName: displayName,
		CreatedBy:   actor.Principal.ID,
		CreatedAt:   s.now(),
	}
	stored, err := s.store.Logs().CreateLogSource(ctx, source)
	if err != nil {
		if errors.Is(err, persistence.ErrLogSourceConflict) || errors.Is(err, persistence.ErrConflict) {
			// A concurrent registration won the race. Re-read the target so an idempotent
			// retry observes the same row instead of a driver error.
			existing, findErr = s.store.Logs().FindLogSourceByTarget(ctx, node.ID, target)
			if findErr == nil {
				return app.IdempotentResult[domain.LogSource]{Value: existing, Replayed: true}, nil
			}
		}
		return app.IdempotentResult[domain.LogSource]{}, mapStoreError(err)
	}
	if err := s.recordAudit(ctx, actor, node, actionLogSourceCreate, contract.AuditOutcomeSuccess, map[string]any{
		"source_id": stored.ID,
		"target":    stored.Target,
	}); err != nil {
		return app.IdempotentResult[domain.LogSource]{}, err
	}
	return app.IdempotentResult[domain.LogSource]{Value: stored}, nil
}

// DeleteSource removes one registration.
func (s *Service) DeleteSource(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	sourceID string, idempotencyKey string) error {
	if err := requireWrite(actor); err != nil {
		return err
	}
	node, err := s.resolveNode(ctx, actor, nodeID)
	if err != nil {
		return err
	}
	if err := requireHumanOrService(actor, "only a user can remove a log source"); err != nil {
		return err
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		return app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required")
	}
	source, err := s.store.Logs().GetLogSource(ctx, node.ID, strings.TrimSpace(sourceID))
	if err != nil {
		return mapStoreError(err)
	}
	if err := s.store.Logs().DeleteLogSource(ctx, node.ID, source.ID); err != nil {
		return mapStoreError(err)
	}
	if err := s.recordAudit(ctx, actor, node, actionLogSourceDelete, contract.AuditOutcomeSuccess, map[string]any{
		"source_id": source.ID,
		"target":    source.Target,
	}); err != nil {
		return err
	}
	return nil
}

// ClaimLogRequest is the Agent claim surface.
func (s *Service) ClaimLogRequest(ctx context.Context, actor app.Actor) (*domain.LogRequest, error) {
	if actor.Principal.Kind != contract.PrincipalKindAgent {
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "only an Agent can claim a log request")
	}
	if err := requireRead(actor); err != nil {
		return nil, err
	}
	request := s.relay.claim(actor.Principal.ID, s.now())
	if request == nil {
		return nil, nil
	}
	// Re-check the scope and capability at claim time, not only when the query was created.
	// A revoked grant must stop work that is already queued.
	node, err := s.store.Nodes().GetNode(ctx, request.nodeID)
	if err != nil {
		s.relay.cancel(actor.Principal.ID, request.id, errRequestGone)
		return nil, mapStoreError(err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		s.relay.cancel(actor.Principal.ID, request.id, errRequestGone)
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "the node is outside the Agent's scope")
	}
	capability := contract.AgentCapabilityKindLogQuery
	if request.follow {
		capability = contract.AgentCapabilityKindLogStream
	}
	allowed, capErr := actor.HasCapability(capability)
	if capErr != nil {
		s.relay.cancel(actor.Principal.ID, request.id, errRequestGone)
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent grants are not resolved")
	}
	if !allowed {
		s.relay.cancel(actor.Principal.ID, request.id, errRequestGone)
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent does not hold the log capability")
	}
	return &domain.LogRequest{
		ID:       request.id,
		AgentID:  request.agentID,
		NodeID:   request.nodeID,
		Source:   request.source,
		Target:   request.target,
		Lines:    request.lines,
		Since:    request.since,
		Until:    request.until,
		Follow:   request.follow,
		MaxBytes: request.maxBytes,
		Deadline: request.deadline,
	}, nil
}

// SubmitLogChunk is the Agent delivery surface.
func (s *Service) SubmitLogChunk(ctx context.Context, actor app.Actor, requestID string,
	input app.LogChunkInput) (app.LogChunkAck, error) {
	if actor.Principal.Kind != contract.PrincipalKindAgent {
		return app.LogChunkAck{}, app.NewAuthError(app.AuthCodePermissionDenied, "only an Agent can deliver log chunks")
	}
	if err := requireRead(actor); err != nil {
		return app.LogChunkAck{}, err
	}
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return app.LogChunkAck{}, invalid("a request id is required")
	}
	if input.Sequence < 1 {
		return app.LogChunkAck{}, invalid("a chunk sequence starts at 1")
	}
	if len(input.Lines) > 128 {
		return app.LogChunkAck{}, invalid("a chunk may carry at most 128 lines")
	}
	if len(input.Reason) > 64 {
		return app.LogChunkAck{}, invalid("the reason exceeds 64 characters")
	}
	if len(input.Failure) > 64 {
		return app.LogChunkAck{}, invalid("the failure code exceeds 64 characters")
	}

	// Re-check the capability on every chunk. A grant removed mid-stream must stop the read,
	// not only the next claim.
	request := s.relay.find(requestID)
	if request == nil {
		return app.LogChunkAck{}, conflict("the log request is no longer active")
	}
	capability := contract.AgentCapabilityKindLogQuery
	if request.follow {
		capability = contract.AgentCapabilityKindLogStream
	}
	allowed, capErr := actor.HasCapability(capability)
	if capErr != nil {
		s.relay.cancel(actor.Principal.ID, requestID, errRequestGone)
		return app.LogChunkAck{}, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent grants are not resolved")
	}
	if !allowed {
		s.relay.cancel(actor.Principal.ID, requestID, errRequestGone)
		return app.LogChunkAck{}, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent no longer holds the log capability")
	}

	prepared := make([]domain.LogLine, 0, len(input.Lines))
	for _, line := range input.Lines {
		streamName := contract.LogStreamName(line.Stream)
		if !knownStreamName(streamName) {
			return app.LogChunkAck{}, invalid("a line carries an undeclared stream name")
		}
		message, truncated := truncateLine(line.Message, domain.MaxLogLineBytes)
		cleaned, redacted := s.scrubber.Scrub(message)
		if len(cleaned) > domain.MaxLogLineBytes {
			cleaned, truncated = truncateLine(cleaned, domain.MaxLogLineBytes)
		}
		prepared = append(prepared, domain.LogLine{
			Timestamp: line.Timestamp.UTC(),
			Stream:    streamName,
			Message:   cleaned,
			Truncated: line.Truncated || truncated || redacted,
		})
	}

	accepted, canceled, err := s.relay.submit(actor.Principal.ID, requestID, input.Sequence,
		prepared, input.Done, input.Truncated, input.Failure, s.now())
	if err != nil {
		switch {
		case errors.Is(err, errRequestGone):
			return app.LogChunkAck{}, conflict("the log request is no longer active")
		case errors.Is(err, errNotOwner):
			return app.LogChunkAck{}, app.NewAuthError(app.AuthCodePermissionDenied, "the log request belongs to another Agent")
		case errors.Is(err, errRequestTimeout):
			return app.LogChunkAck{Accepted: false, Canceled: true}, nil
		default:
			return app.LogChunkAck{}, fmt.Errorf("logs: submit chunk: %w", err)
		}
	}
	return app.LogChunkAck{Accepted: accepted, Canceled: canceled}, nil
}

// normalize validates a query and resolves a registered file target.
func (s *Service) normalize(ctx context.Context, node domain.Node, input app.LogQueryInput,
	follow bool) (domain.NormalizedLogQuery, error) {
	query := domain.LogQuery{
		NodeID:   node.ID,
		Source:   input.Source,
		Target:   input.Target,
		SourceID: input.SourceID,
		Lines:    input.Lines,
		Since:    input.Since,
		Until:    input.Until,
		Follow:   follow,
		MaxBytes: input.MaxBytes,
	}
	// A requested value above this instance's ceiling is refused, not silently clamped. The
	// caller must know its request was not honoured; the Agent still clamps to its own local
	// limit when the accepted configuration is lower than the instance ceiling.
	if query.Lines > s.maxLines {
		return domain.NormalizedLogQuery{}, invalid("the requested line count exceeds the configured ceiling")
	}
	if query.MaxBytes > s.maxBytes {
		return domain.NormalizedLogQuery{}, invalid("the requested byte count exceeds the configured ceiling")
	}
	normalized, err := query.Normalize(s.now())
	if err != nil {
		if errors.Is(err, domain.ErrLogQueryInvalid) {
			return domain.NormalizedLogQuery{}, invalid(err.Error())
		}
		return domain.NormalizedLogQuery{}, err
	}
	if normalized.EffectiveUntil.Sub(normalized.EffectiveSince) > s.maxWindow {
		return domain.NormalizedLogQuery{}, invalid("the time window exceeds the configured ceiling")
	}
	if normalized.Source == contract.LogSourceKindFile {
		source, err := s.store.Logs().GetLogSource(ctx, node.ID, normalized.SourceID)
		if err != nil {
			return domain.NormalizedLogQuery{}, mapStoreError(err)
		}
		normalized.Target = source.Target
	}
	return normalized, nil
}

// resolveNode loads a node and authorizes the caller's scope against it.
func (s *Service) resolveNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID) (domain.Node, error) {
	nodeID = domain.NodeID(strings.TrimSpace(string(nodeID)))
	if nodeID == "" {
		return domain.Node{}, invalid("a node id is required")
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return domain.Node{}, mapStoreError(err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		// The notes for this Issue are explicit: a node outside the caller's scope is a
		// forbidden read, not a hidden not-found. The denial is audited by the adapter.
		return domain.Node{}, app.NewAuthError(app.AuthCodePermissionDenied, "the node is outside the caller's resource scope")
	}
	return node, nil
}

// agentForNode returns the active Agent of a node and proves it holds the capability.
func (s *Service) agentForNode(ctx context.Context, node domain.Node,
	capability contract.AgentCapabilityKind) (domain.AgentIdentity, error) {
	active := contract.AgentIdentityStatusActive
	page, err := s.store.Agents().ListAgentIdentities(ctx, persistence.AgentFilter{
		Statuses: []domain.AgentIdentityStatus{active},
		NodeID:   &node.ID,
		Scoped:   false,
	}, persistence.Page{Limit: 1})
	if err != nil {
		return domain.AgentIdentity{}, mapStoreError(err)
	}
	if len(page.Items) == 0 {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodeConflict,
			"the node has no active Agent to read logs from")
	}
	// ListAgentIdentities returns the identity projection without its capability rows; the
	// capability check must read the same stored grants the Agent will be authorized with.
	agent, err := s.store.Agents().GetAgentIdentity(ctx, page.Items[0].ID)
	if err != nil {
		return domain.AgentIdentity{}, mapStoreError(err)
	}
	if !agentHasCapability(agent, capability) {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodeConflict,
			"the node's Agent is not granted the required log capability")
	}
	return agent, nil
}

// agentHasCapability reports whether the identity carries a granted log capability.
func agentHasCapability(agent domain.AgentIdentity, capability contract.AgentCapabilityKind) bool {
	for _, granted := range agent.Capabilities {
		if granted.Kind == capability {
			return true
		}
	}
	return false
}

// recordAudit appends one log audit event.
func (s *Service) recordAudit(ctx context.Context, actor app.Actor, node domain.Node,
	action string, outcome contract.AuditOutcome, detail map[string]any) error {
	if s.audit == nil {
		return nil
	}
	id, err := s.newID()
	if err != nil {
		return fmt.Errorf("logs: generate audit id: %w", err)
	}
	now := s.now()
	auditActor := domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportREST
	}
	event := domain.AuditEvent{
		ID:         id,
		OccurredAt: now,
		RecordedAt: now,
		Action:     action,
		Outcome:    outcome,
		Actor:      auditActor,
		Target: []domain.ResourceScope{{
			Type: contract.ScopeTypeNode,
			ID:   node.ID,
		}},
		RequestID:   actor.RequestID,
		Transport:   transport,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: detail,
	}
	if _, err := s.audit.Record(ctx, event); err != nil {
		s.logger.Error("log audit record failed", slog.String("action", action), slog.String("error", err.Error()))
		return fmt.Errorf("logs: record audit: %w", err)
	}
	return nil
}

// mapStoreError translates persistence failures into safe application errors.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the node or log source was not found")
	case errors.Is(err, persistence.ErrConflict), errors.Is(err, persistence.ErrLogSourceConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the log source conflicts with existing state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the log source is not storable")
	default:
		return fmt.Errorf("logs: %w", err)
	}
}

// requireRead checks the log-read permission.
func requireRead(actor app.Actor) error {
	if !actor.Can(domain.PermissionLogsRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot read node logs")
	}
	return nil
}

// requireWrite checks the node-write permission needed to change the file allowlist.
func requireWrite(actor app.Actor) error {
	if !actor.Can(domain.PermissionNodesWrite) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot register a log source")
	}
	return nil
}

// requireHumanOrService refuses an Agent on a human-facing surface.
//
// An Agent may report and may claim work addressed to it; it may not open a user-facing query
// or change the allowlist, even if its owner happens to hold the permission.
func requireHumanOrService(actor app.Actor, detail string) error {
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		return app.NewAuthError(app.AuthCodePermissionDenied, detail)
	}
	return nil
}

// knownStreamName reports whether a line's stream is declared.
func knownStreamName(name contract.LogStreamName) bool {
	switch name {
	case contract.LogStreamNameStdout, contract.LogStreamNameStderr,
		contract.LogStreamNameJournal, contract.LogStreamNameFile:
		return true
	default:
		return false
	}
}

// auditReason maps an internal failure to a stable, content-free reason.
func auditReason(err error) string {
	switch {
	case errors.Is(err, errRequestTimeout):
		return "timeout"
	case errors.Is(err, errClientClosed), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "client_disconnected"
	case errors.Is(err, errRequestGone):
		return "request_gone"
	case errors.Is(err, errSourceFailed):
		return "source_failed"
	default:
		return "agent_failure"
	}
}

// invalid, conflict, rateLimited and unavailable build the stable problem shapes.
func invalid(detail string) error {
	return app.NewAuthError(app.AuthCodeValidationFailed, detail)
}

func conflict(detail string) error {
	return app.NewAuthError(app.AuthCodeConflict, detail)
}

func rateLimited(detail string) error {
	err := app.NewAuthError(app.AuthCodeRateLimited, detail)
	err.RetryAfter = 5 * time.Second
	return err
}

func unavailable(detail string) error {
	err := app.NewAuthError(app.AuthCodeDependencyUnavailable, detail)
	err.RetryAfter = 5 * time.Second
	return err
}
