package healthchecks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Errors returned to an adapter. They are stable and never contain a remote response body.
var (
	// ErrForbidden reports a caller without the node permission or scope.
	ErrForbidden = errors.New("healthcheck operation is not authorized")
	// ErrInvalid reports a malformed request.
	ErrInvalid = errors.New("invalid healthcheck request")
	// ErrNotFound reports a missing binding or remote check.
	ErrNotFound = errors.New("healthcheck binding not found")
	// ErrConflict reports a live duplicate binding or an illegal local state change.
	ErrConflict = errors.New("healthcheck binding conflicts with existing state")
	// ErrUnavailable reports an external service failure. It never changes a local binding
	// unless the operation explicitly says the local side remains authoritative (unbind).
	ErrUnavailable = errors.New("healthchecks service is unavailable")
)

// API is the remote surface the service consumes.
type API interface {
	GetCheck(ctx context.Context, checkUUID string) (domain.HealthcheckCheck, error)
	CreateCheck(ctx context.Context, input domain.HealthcheckCheckInput) (domain.HealthcheckCheck, error)
	PauseCheck(ctx context.Context, checkUUID string) error
	Ping(ctx context.Context, pingURL string, kind domain.HealthcheckPingKind) PingResult
	DefaultPingURL(checkUUID string) string
}

// AuditRecorder appends an event in the caller's local transaction.
type AuditRecorder interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Config configures the healthcheck service.
type Config struct {
	// Store is the persistence surface. It is required.
	Store persistence.Store
	// API is the Healthchecks adapter. It is required: a service that cannot deliver a
	// check-in has nothing to offer.
	API API
	// Audit chains every binding mutation and every failure-threshold crossing. It is required.
	Audit AuditRecorder
	// Clock supplies timestamps. A nil clock uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// Retry bounds check-in attempts. The zero value uses the documented defaults.
	Retry domain.HealthcheckRetryPolicy
	// Queue bounds intake, delivery and retention. The zero value uses the documented defaults.
	Queue domain.HealthcheckQueuePolicy
	// Logger receives operational lines. It never receives a check uuid, a ping URL, an API key
	// or a response body.
	Logger *slog.Logger
}

// Service implements the Healthchecks application surface and the Task Engine observer.
type Service struct {
	store  persistence.Store
	api    API
	audit  AuditRecorder
	clock  domain.Clock
	newID  func() (string, error)
	retry  domain.HealthcheckRetryPolicy
	queue  domain.HealthcheckQueuePolicy
	logger *slog.Logger
}

var (
	_ domain.TaskTransitionObserver = (*Service)(nil)
	_ app.HealthcheckService        = (*Service)(nil)
	_ API                           = (*Client)(nil)
)

// New validates the configuration.
func New(config Config) (*Service, error) {
	switch {
	case config.Store == nil:
		return nil, errors.New("healthchecks: store is required")
	case config.API == nil:
		return nil, errors.New("healthchecks: an API adapter is required")
	case config.Audit == nil:
		return nil, errors.New("healthchecks: an audit writer is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	retry := config.Retry
	if retry.MaxAttempts == 0 {
		retry = domain.DefaultHealthcheckRetryPolicy()
	}
	if err := retry.Validate(); err != nil {
		return nil, fmt.Errorf("healthcheck retry policy: %w", err)
	}
	queue := config.Queue
	if queue.MaxPending == 0 {
		queue = domain.DefaultHealthcheckQueuePolicy()
	}
	if err := queue.Validate(); err != nil {
		return nil, fmt.Errorf("healthcheck queue policy: %w", err)
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		store:  config.Store,
		api:    config.API,
		audit:  config.Audit,
		clock:  config.Clock,
		newID:  config.NewID,
		retry:  retry,
		queue:  queue,
		logger: logger,
	}, nil
}

// Now reports the service clock.
func (s *Service) Now() domain.Timestamp { return s.clock.Now().UTC() }

// CreateCheck creates one managed check and binds it to a node/task type.
//
// The remote check is created first because its uuid and ping URL are authoritative. If the local
// insert then fails, the remote check is paused on a best-effort basis and the error is returned;
// an orphaned check is paused rather than left to alert. No existing check is ever renamed or
// reconfigured by this method.
func (s *Service) CreateCheck(ctx context.Context, actor app.Actor, input domain.HealthcheckCreateInput) (domain.HealthcheckBinding, error) {
	if err := s.validateBindingTarget(input.NodeID, input.TaskType); err != nil {
		return domain.HealthcheckBinding{}, err
	}
	name := strings.TrimSpace(input.CheckName)
	if err := domain.ValidateHealthcheckCheckName(name); err != nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if input.PeriodSeconds < 0 || input.GraceSeconds < 0 {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: period and grace must not be negative", ErrInvalid)
	}
	if err := authorizeNode(ctx, s.store, actor, input.NodeID, true); err != nil {
		return domain.HealthcheckBinding{}, err
	}
	existing, err := s.store.Healthchecks().GetBindingForNodeTask(ctx, input.NodeID, input.TaskType)
	switch {
	case err == nil:
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: task type %s already binds check %s",
			ErrConflict, input.TaskType, existing.CheckName)
	case !errors.Is(err, persistence.ErrNotFound):
		return domain.HealthcheckBinding{}, fmt.Errorf("read healthcheck binding: %w", err)
	}

	check, err := s.api.CreateCheck(ctx, domain.HealthcheckCheckInput{
		Name:          name,
		PeriodSeconds: input.PeriodSeconds,
		GraceSeconds:  input.GraceSeconds,
	})
	if err != nil {
		return domain.HealthcheckBinding{}, mapHealthcheckAPIError(err)
	}
	pingURL := strings.TrimSpace(check.PingURL)
	if pingURL == "" {
		pingURL = s.api.DefaultPingURL(check.UUID)
	}
	if err := domain.ValidateHealthcheckCheckUUID(check.UUID); err != nil {
		s.pauseOrphan(ctx, check.UUID)
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: remote check uuid is invalid", ErrUnavailable)
	}
	if pingURL == "" {
		s.pauseOrphan(ctx, check.UUID)
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: remote check has no ping url", ErrUnavailable)
	}

	now := s.Now()
	id, err := s.newID()
	if err != nil {
		s.pauseOrphan(ctx, check.UUID)
		return domain.HealthcheckBinding{}, fmt.Errorf("generate healthcheck binding id: %w", err)
	}
	checkName := strings.TrimSpace(check.Name)
	if checkName == "" {
		checkName = name
	}
	period := check.PeriodSeconds
	if period <= 0 {
		period = input.PeriodSeconds
	}
	grace := check.GraceSeconds
	if grace <= 0 {
		grace = input.GraceSeconds
	}
	state := domain.HealthcheckBindingActive
	if check.IsPaused() {
		state = domain.HealthcheckBindingPaused
	}
	binding := domain.HealthcheckBinding{
		ID:            id,
		CheckUUID:     check.UUID,
		CheckName:     checkName,
		NodeID:        input.NodeID,
		TaskType:      input.TaskType,
		Mode:          domain.HealthcheckManaged,
		State:         state,
		PingURL:       pingURL,
		PeriodSeconds: period,
		GraceSeconds:  grace,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := binding.Validate(); err != nil {
		s.pauseOrphan(ctx, check.UUID)
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := s.insertBinding(ctx, actor, binding, domain.AuditActionHealthcheckCheckCreated, "create"); err != nil {
		s.pauseOrphan(ctx, check.UUID)
		return domain.HealthcheckBinding{}, err
	}
	return binding, nil
}

// BindCheck binds an existing check without modifying it.
//
// The remote check is read before any local row exists, so a failure cannot leave a binding that
// points at a check FleetOps never observed. The check's name, period, grace window and history
// are stored as a snapshot and are never rewritten.
func (s *Service) BindCheck(ctx context.Context, actor app.Actor, input domain.HealthcheckBindInput) (domain.HealthcheckBinding, error) {
	if err := s.validateBindingTarget(input.NodeID, input.TaskType); err != nil {
		return domain.HealthcheckBinding{}, err
	}
	if err := domain.ValidateHealthcheckCheckUUID(input.CheckUUID); err != nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := authorizeNode(ctx, s.store, actor, input.NodeID, true); err != nil {
		return domain.HealthcheckBinding{}, err
	}
	if existing, err := s.store.Healthchecks().FindLiveBindingByCheck(ctx, input.CheckUUID); err == nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: check is already bound to %s on node %s",
			ErrConflict, existing.TaskType, existing.NodeID)
	} else if !errors.Is(err, persistence.ErrNotFound) {
		return domain.HealthcheckBinding{}, fmt.Errorf("read healthcheck binding: %w", err)
	}
	if existing, err := s.store.Healthchecks().GetBindingForNodeTask(ctx, input.NodeID, input.TaskType); err == nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: task type %s already binds check %s",
			ErrConflict, input.TaskType, existing.CheckName)
	} else if !errors.Is(err, persistence.ErrNotFound) {
		return domain.HealthcheckBinding{}, fmt.Errorf("read healthcheck binding: %w", err)
	}

	check, err := s.api.GetCheck(ctx, input.CheckUUID)
	if err != nil {
		return domain.HealthcheckBinding{}, mapHealthcheckAPIError(err)
	}
	if check.UUID != input.CheckUUID {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: remote check uuid does not match the request", ErrUnavailable)
	}
	pingURL := strings.TrimSpace(check.PingURL)
	if pingURL == "" {
		pingURL = s.api.DefaultPingURL(check.UUID)
	}
	if pingURL == "" {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: remote check has no ping url", ErrUnavailable)
	}
	now := s.Now()
	id, err := s.newID()
	if err != nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("generate healthcheck binding id: %w", err)
	}
	state := domain.HealthcheckBindingActive
	if check.IsPaused() {
		state = domain.HealthcheckBindingPaused
	}
	binding := domain.HealthcheckBinding{
		ID:            id,
		CheckUUID:     check.UUID,
		CheckName:     check.Name,
		NodeID:        input.NodeID,
		TaskType:      input.TaskType,
		Mode:          domain.HealthcheckLinked,
		State:         state,
		PingURL:       pingURL,
		PeriodSeconds: check.PeriodSeconds,
		GraceSeconds:  check.GraceSeconds,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := binding.Validate(); err != nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := s.insertBinding(ctx, actor, binding, domain.AuditActionHealthcheckCheckBound, "bind"); err != nil {
		return domain.HealthcheckBinding{}, err
	}
	return binding, nil
}

func (s *Service) insertBinding(ctx context.Context, actor app.Actor, binding domain.HealthcheckBinding, action, operation string) error {
	var insertErr error
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		insertErr = nil
		if err := authorizeNode(ctx, repos, actor, binding.NodeID, true); err != nil {
			return err
		}
		insertErr = repos.Healthchecks().CreateBinding(ctx, binding)
		if insertErr != nil {
			return insertErr
		}
		return s.auditBinding(ctx, repos, actor, action, binding, map[string]any{"operation": operation})
	})
	// Only the outer transaction translates driver constraints. An audit conflict
	// is not evidence that another request bound the same check.
	if insertErr != nil && err != nil {
		return mapHealthcheckStoreError(err)
	}
	return err
}

// Pause pauses a binding and its remote check.
//
// A remote failure leaves the binding active: the operator asked for a state FleetOps could not
// confirm, and pretending it is paused would hide a check that still alerts. The failure is
// returned and the binding remains observable.
func (s *Service) Pause(ctx context.Context, actor app.Actor, bindingID string) (domain.HealthcheckBinding, error) {
	binding, err := s.bindingForWrite(ctx, actor, bindingID)
	if err != nil {
		return domain.HealthcheckBinding{}, err
	}
	if binding.State == domain.HealthcheckBindingPaused {
		return binding, nil
	}
	if binding.State == domain.HealthcheckBindingUnbound {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: an unbound check cannot be paused", ErrConflict)
	}
	if err := s.api.PauseCheck(ctx, binding.CheckUUID); err != nil {
		return domain.HealthcheckBinding{}, mapHealthcheckAPIError(err)
	}
	paused, _, err := s.stopBinding(ctx, binding.ID, bindingStop{
		actor: actor, now: s.Now(), target: domain.HealthcheckBindingPaused,
	})
	return paused, err
}

// Unbind releases a binding without deleting the remote check.
//
// The local unbind is authoritative: it is committed even when the best-effort remote pause for a
// managed check fails, because the operator asked FleetOps to stop pinging this check. The failure
// is stored on the binding and an operator can pause the remote check manually.
func (s *Service) Unbind(ctx context.Context, actor app.Actor, bindingID string) (domain.HealthcheckBinding, error) {
	binding, err := s.bindingForWrite(ctx, actor, bindingID)
	if err != nil {
		return domain.HealthcheckBinding{}, err
	}
	if binding.State == domain.HealthcheckBindingUnbound {
		return binding, nil
	}
	var remoteErr error
	if binding.Mode == domain.HealthcheckManaged {
		remoteErr = s.api.PauseCheck(ctx, binding.CheckUUID)
	}
	unbound, changed, err := s.stopBinding(ctx, binding.ID, bindingStop{
		actor: actor, now: s.Now(), target: domain.HealthcheckBindingUnbound, remoteErr: remoteErr,
	})
	if changed && remoteErr != nil {
		s.logger.Warn("healthcheck remote pause failed during unbind",
			slog.String("binding_id", binding.ID),
			slog.String("error_code", unbound.LastErrorCode))
	}
	return unbound, err
}

type bindingStop struct {
	actor     app.Actor
	now       domain.Timestamp
	target    domain.HealthcheckBindingState
	automatic bool
	remoteErr error
}

// stopBinding reloads mutable fields after the remote call. A late result must never
// overwrite a newer delivery or move an unbound row back to paused.
func (s *Service) stopBinding(ctx context.Context, id string, stop bindingStop) (domain.HealthcheckBinding, bool, error) {
	var current domain.HealthcheckBinding
	changed := false
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		repo := repos.Healthchecks()
		var err error
		changed = false
		current, err = repo.GetBinding(ctx, id)
		if err != nil {
			return mapHealthcheckStoreError(err)
		}
		if stop.automatic {
			node, err := repos.Nodes().GetNode(ctx, current.NodeID)
			if err != nil {
				return err
			}
			if current.State != domain.HealthcheckBindingActive ||
				(node.Status() != contract.NodeStatusDisabled && node.Status() != contract.NodeStatusRetired) {
				return nil
			}
		} else if err := authorizeNode(ctx, repos, stop.actor, current.NodeID, true); err != nil {
			return err
		}
		if current.State == stop.target {
			return nil
		}
		if current.State == domain.HealthcheckBindingUnbound {
			return ErrConflict
		}
		current.UpdatedAt = stop.now
		current.LastErrorCode = ""
		current.LastError = ""
		if stop.remoteErr != nil {
			current.LastErrorCode = healthcheckAPIErrorCode(stop.remoteErr)
			current.LastError = sanitizeHealthcheckError(stop.remoteErr)
			if stop.target == domain.HealthcheckBindingPaused {
				// A failed automatic pause is a diagnostic, not a state transition.
				return repo.UpdateBinding(ctx, current)
			}
		}

		action := domain.AuditActionHealthcheckCheckPaused
		reason := domain.HealthcheckReasonBindingPaused
		detail := map[string]any{"operation": "pause", "reason": "operator_request"}
		if stop.target == domain.HealthcheckBindingUnbound {
			action = domain.AuditActionHealthcheckCheckUnbound
			reason = domain.HealthcheckReasonBindingUnbound
			detail = map[string]any{"operation": "unbind"}
			if current.Mode == domain.HealthcheckManaged {
				detail["remote_pause_ok"] = stop.remoteErr == nil
				detail["remote_error_code"] = current.LastErrorCode
			}
		}
		if stop.automatic {
			detail = map[string]any{"operation": "node_disable", "reason": "node_disabled"}
		}
		current.State = stop.target
		if err := repo.UpdateBinding(ctx, current); err != nil {
			return mapHealthcheckStoreError(err)
		}
		if _, err := repo.ExpirePingsForBinding(ctx, id, stop.now, reason); err != nil {
			return fmt.Errorf("cancel pending healthcheck pings: %w", err)
		}
		changed = true
		return s.auditBinding(ctx, repos, stop.actor, action, current, detail)
	})
	if err != nil {
		return domain.HealthcheckBinding{}, false, err
	}
	return current, changed, nil
}

// ListBindings returns the bindings visible to the caller.
func (s *Service) ListBindings(ctx context.Context, actor app.Actor, nodeID *domain.NodeID) ([]domain.HealthcheckBinding, error) {
	if err := requireHealthcheckRead(actor); err != nil {
		return nil, err
	}
	filter := domain.HealthcheckBindingFilter{}
	switch {
	case nodeID != nil:
		if err := authorizeNode(ctx, s.store, actor, *nodeID, false); err != nil {
			return nil, err
		}
		filter.NodeID = nodeID
	case actor.HasInstanceScope():
		filter.Unrestricted = true
	default:
		allowed, err := s.allowedNodeIDs(ctx, actor)
		if err != nil {
			return nil, err
		}
		filter.Scoped = true
		filter.AllowedNodeIDs = allowed
	}
	bindings, err := s.store.Healthchecks().ListBindings(ctx, filter, 200)
	if err != nil {
		return nil, fmt.Errorf("list healthcheck bindings: %w", err)
	}
	return bindings, nil
}

// ListPings returns the most recent check-ins of one binding.
func (s *Service) ListPings(ctx context.Context, actor app.Actor, bindingID string, limit int) ([]domain.HealthcheckPing, error) {
	if err := requireHealthcheckRead(actor); err != nil {
		return nil, err
	}
	binding, err := s.store.Healthchecks().GetBinding(ctx, bindingID)
	if err != nil {
		return nil, mapHealthcheckStoreError(err)
	}
	if err := authorizeNode(ctx, s.store, actor, binding.NodeID, false); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	pings, err := s.store.Healthchecks().ListPings(ctx, domain.HealthcheckPingFilter{
		BindingID: &bindingID,
	}, limit)
	if err != nil {
		return nil, fmt.Errorf("list healthcheck pings: %w", err)
	}
	return pings, nil
}

// Status reports integration health for an instance-scoped operator.
func (s *Service) Status(ctx context.Context, actor app.Actor) (domain.HealthcheckStatus, error) {
	if err := requireHealthcheckRead(actor); err != nil {
		return domain.HealthcheckStatus{}, err
	}
	if !actor.HasInstanceScope() {
		return domain.HealthcheckStatus{}, ErrForbidden
	}
	status, err := s.store.Healthchecks().Status(ctx, s.queue.FailureThreshold)
	if err != nil {
		return domain.HealthcheckStatus{}, fmt.Errorf("read healthcheck status: %w", err)
	}
	return status, nil
}

// TaskTransitioned enqueues the check-in for one committed task transition.
//
// It never calls the remote service: the row is durable first and delivery happens in Process.
// A delivery failure therefore cannot fail, delay or roll back the task. A task type with no
// binding, or a state with no check-in, has no effect.
func (s *Service) TaskTransitioned(ctx context.Context, transition domain.TaskTransition) {
	if s == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Error("healthcheck transition observer panicked",
				slog.String("task_id", transition.TaskID))
		}
	}()
	kind, ok := domain.HealthcheckPingKindForTaskStatus(transition.Status)
	if !ok {
		return
	}
	nodeID, ok := s.resolveTransitionNode(ctx, transition)
	if !ok {
		return
	}
	binding, err := s.store.Healthchecks().GetBindingForNodeTask(ctx, nodeID, transition.TaskType)
	if errors.Is(err, persistence.ErrNotFound) {
		return
	}
	if err != nil {
		s.logger.Warn("healthcheck binding lookup failed",
			slog.String("task_id", transition.TaskID),
			slog.String("error", err.Error()))
		return
	}
	if binding.State != domain.HealthcheckBindingActive {
		return
	}
	ping, ok := domain.HealthcheckPingForTransition(binding, transition)
	if !ok || ping.Kind != kind {
		return
	}
	id, err := s.newID()
	if err != nil {
		s.logger.Warn("healthcheck ping id generation failed",
			slog.String("task_id", transition.TaskID),
			slog.String("error", err.Error()))
		return
	}
	now := s.Now()
	ping.ID = id
	ping.State = domain.HealthcheckPingPending
	ping.Attempts = 0
	ping.NextAttemptAt = &now
	ping.CreatedAt = now
	ping.UpdatedAt = now
	var inserted bool
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		inserted = false
		current, err := repos.Healthchecks().GetBinding(ctx, binding.ID)
		if err != nil {
			return err
		}
		if current.State != domain.HealthcheckBindingActive {
			return nil
		}
		// A failed remote pause leaves the binding active. Ineligible pings must
		// not evict another node's pending work from the bounded queue.
		node, err := repos.Nodes().GetNode(ctx, current.NodeID)
		if err != nil {
			return err
		}
		if node.Status() == contract.NodeStatusDisabled || node.Status() == contract.NodeStatusRetired {
			return nil
		}
		inserted, err = repos.Healthchecks().EnqueuePing(ctx, ping, s.queue.MaxPending)
		return err
	})
	if err != nil {
		s.logger.Warn("healthcheck ping enqueue failed",
			slog.String("task_id", transition.TaskID),
			slog.String("error", err.Error()))
		return
	}
	if !inserted {
		s.logger.Debug("healthcheck ping duplicate or binding stopped",
			slog.String("task_id", transition.TaskID),
			slog.String("kind", string(kind)))
	}
}

// Process runs one bounded pass: reconcile disabled nodes, expire overdue pings, deliver due
// pings. It returns an error only for a storage failure; an external failure is stored on the
// ping row and counted, because that is what makes an outage observable instead of an exception.
func (s *Service) Process(ctx context.Context, now domain.Timestamp) (domain.HealthcheckProcessResult, error) {
	var result domain.HealthcheckProcessResult
	if now.IsZero() {
		return result, errors.New("healthcheck pass instant is required")
	}
	now = now.UTC()

	reconciled, err := s.reconcileDisabledNodes(ctx, now)
	result.BindingsChecked = reconciled.checked
	result.Paused = reconciled.paused
	result.Unbound = reconciled.unbound
	if err != nil {
		return result, err
	}

	expired, err := s.store.Healthchecks().ExpirePendingPings(ctx, now, now.Add(-s.queue.PendingTTL.Duration()))
	if err != nil {
		return result, fmt.Errorf("expire pending healthcheck pings: %w", err)
	}
	result.PendingExpired = expired

	due, err := s.store.Healthchecks().DuePings(ctx, now, s.queue.MaxPingsPerRun)
	if err != nil {
		return result, fmt.Errorf("read due healthcheck pings: %w", err)
	}
	for index := range due {
		state, recorded, alerted, deliverErr := s.deliverPing(ctx, due[index], now)
		if deliverErr != nil {
			return result, fmt.Errorf("deliver healthcheck ping %s: %w", due[index].ID, deliverErr)
		}
		if !recorded {
			result.Skipped++
			continue
		}
		result.PingsAttempted++
		if alerted {
			result.Alerts++
		}
		switch state {
		case domain.HealthcheckPingDelivered:
			result.Delivered++
		case domain.HealthcheckPingPending:
			result.Retried++
		case domain.HealthcheckPingFailed:
			result.Failed++
		case domain.HealthcheckPingExpired:
			result.Expired++
		default:
			return result, fmt.Errorf("healthcheck ping %s reached undeclared state %q", due[index].ID, state)
		}
	}
	return result, nil
}

// reconcileResult counts one reconciliation pass.
type reconcileResult struct {
	checked int
	paused  int
	unbound int
}

// reconcileDisabledNodes applies the node-disable rule.
//
// A managed check is paused and kept in place. A linked check is unbound locally and never
// deleted. An external pause failure leaves the binding active and records the failure, so the
// next pass retries instead of pretending the check is paused.
func (s *Service) reconcileDisabledNodes(ctx context.Context, now domain.Timestamp) (reconcileResult, error) {
	var result reconcileResult
	bindings, err := s.store.Healthchecks().ListDisabledNodeBindings(ctx, s.queue.MaxBindingsPerRun)
	if err != nil {
		return result, fmt.Errorf("read healthcheck bindings for disabled nodes: %w", err)
	}
	result.checked = len(bindings)
	for _, binding := range bindings {
		stop := bindingStop{actor: healthcheckSystemActor(), now: now, automatic: true}
		switch binding.Mode {
		case domain.HealthcheckManaged:
			stop.target = domain.HealthcheckBindingPaused
			stop.remoteErr = s.api.PauseCheck(ctx, binding.CheckUUID)
		case domain.HealthcheckLinked:
			stop.target = domain.HealthcheckBindingUnbound
		default:
			return result, fmt.Errorf("%w: undeclared management mode %q", persistence.ErrInvalidRecord, binding.Mode)
		}
		current, changed, err := s.stopBinding(ctx, binding.ID, stop)
		if err != nil {
			return result, fmt.Errorf("reconcile healthcheck binding: %w", err)
		}
		if stop.remoteErr != nil {
			s.logger.Warn("healthcheck pause on disabled node failed",
				slog.String("binding_id", binding.ID),
				slog.String("error_code", healthcheckAPIErrorCode(stop.remoteErr)))
		}
		if changed {
			if current.State == domain.HealthcheckBindingPaused {
				result.paused++
			} else {
				result.unbound++
			}
		}
	}
	return result, nil
}

// deliverPing sends one due check-in and records exactly one attempt.
func (s *Service) deliverPing(ctx context.Context, ping domain.HealthcheckPing, now domain.Timestamp) (domain.HealthcheckPingState, bool, bool, error) {
	binding, err := s.store.Healthchecks().GetBinding(ctx, ping.BindingID)
	if errors.Is(err, persistence.ErrNotFound) {
		state, recorded, expireErr := s.expirePing(ctx, ping, now, domain.HealthcheckReasonBindingUnbound)
		return state, recorded, false, expireErr
	}
	if err != nil {
		return "", false, false, err
	}
	if binding.State != domain.HealthcheckBindingActive {
		reason := domain.HealthcheckReasonBindingPaused
		if binding.State == domain.HealthcheckBindingUnbound {
			reason = domain.HealthcheckReasonBindingUnbound
		}
		state, recorded, expireErr := s.expirePing(ctx, ping, now, reason)
		return state, recorded, false, expireErr
	}

	attempt := ping.Attempts + 1
	result := s.api.Ping(ctx, binding.PingURL, ping.Kind)
	outcome := result.Outcome
	if !outcome.IsKnown() {
		outcome = domain.HealthcheckAttemptPermanentFailure
		result.StatusCode = 0
		result.ErrorCode = "invalid_ping_outcome"
		result.Err = errors.New("the healthchecks adapter returned an undeclared outcome")
	}

	updated := ping
	updated.Attempts = attempt
	updated.UpdatedAt = now
	updated.StatusCode = result.StatusCode
	updated.LatencyMS = result.Latency.Milliseconds()
	updated.LastErrorCode = result.ErrorCode
	updated.LastError = sanitizeHealthcheckError(result.Err)
	updated.NextAttemptAt = nil
	updated.DeliveredAt = nil
	updated.TerminalReason = ""

	switch outcome {
	case domain.HealthcheckAttemptDelivered:
		updated.State = domain.HealthcheckPingDelivered
		deliveredAt := now
		updated.DeliveredAt = &deliveredAt
	case domain.HealthcheckAttemptPermanentFailure:
		updated.State = domain.HealthcheckPingFailed
		updated.TerminalReason = domain.HealthcheckReasonPermanent
	case domain.HealthcheckAttemptRetryableFailure:
		if attempt >= s.retry.MaxAttempts {
			updated.State = domain.HealthcheckPingFailed
			updated.TerminalReason = domain.HealthcheckReasonRetryExhausted
		} else {
			updated.State = domain.HealthcheckPingPending
			next := now.Add(s.retry.Delay(attempt))
			updated.NextAttemptAt = &next
		}
	default:
		return "", false, false, fmt.Errorf("undeclared healthcheck outcome %q", outcome)
	}

	recorded, alerted, err := s.recordDelivery(ctx, updated, outcome)
	if err != nil || !recorded {
		return "", false, false, err
	}
	return updated.State, true, alerted, nil
}

// recordDelivery counts only attempts that win the pending-row comparison. The binding
// counter and an optional threshold event must commit with that same attempt.
func (s *Service) recordDelivery(ctx context.Context, ping domain.HealthcheckPing, outcome domain.HealthcheckAttemptOutcome) (bool, bool, error) {
	var recorded bool
	var action string
	var binding domain.HealthcheckBinding
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		repo := repos.Healthchecks()
		var err error
		recorded, action = false, ""
		binding, err = repo.GetBinding(ctx, ping.BindingID)
		if err != nil {
			return err
		}
		if binding.State != domain.HealthcheckBindingActive {
			return nil
		}
		recorded, err = repo.RecordPingAttempt(ctx, persistence.HealthcheckPingUpdate{
			Ping:             ping,
			ExpectedAttempts: ping.Attempts - 1,
		})
		if err != nil || !recorded {
			return err
		}
		previous := binding.ConsecutiveFailures
		binding.UpdatedAt = ping.UpdatedAt
		binding.LastPingAt = &ping.UpdatedAt
		binding.LastPingKind = ping.Kind
		binding.LastPingOutcome = outcome
		binding.LastStatusCode = ping.StatusCode
		binding.LastLatencyMS = ping.LatencyMS
		binding.LastErrorCode = ping.LastErrorCode
		binding.LastError = ping.LastError
		if outcome == domain.HealthcheckAttemptDelivered {
			binding.ConsecutiveFailures = 0
			if previous >= s.queue.FailureThreshold {
				action = domain.AuditActionHealthcheckPingRecovered
			}
		} else if ping.State == domain.HealthcheckPingFailed {
			binding.ConsecutiveFailures++
			if binding.ConsecutiveFailures == s.queue.FailureThreshold {
				action = domain.AuditActionHealthcheckPingFailed
			}
		}
		if err := repo.UpdateBinding(ctx, binding); err != nil {
			return fmt.Errorf("record healthcheck delivery on binding: %w", err)
		}
		if action != "" {
			return s.recordPingAlert(ctx, repos, binding, action, previous)
		}
		return nil
	})
	if err != nil {
		return false, false, err
	}
	if action != "" {
		level := slog.LevelWarn
		if action == domain.AuditActionHealthcheckPingRecovered {
			level = slog.LevelInfo
		}
		s.logger.Log(ctx, level, "healthcheck failure threshold state changed",
			slog.String("binding_id", binding.ID),
			slog.String("action", action),
			slog.Int("consecutive_failures", binding.ConsecutiveFailures))
	}
	return recorded, action != "", nil
}

// expirePing cancels one due ping whose binding no longer accepts check-ins.
func (s *Service) expirePing(ctx context.Context, ping domain.HealthcheckPing, now domain.Timestamp, reason string) (domain.HealthcheckPingState, bool, error) {
	updated := ping
	updated.State = domain.HealthcheckPingExpired
	updated.TerminalReason = reason
	updated.UpdatedAt = now
	updated.NextAttemptAt = nil
	updated.DeliveredAt = nil
	recorded, err := s.store.Healthchecks().RecordPingAttempt(ctx, persistence.HealthcheckPingUpdate{
		Ping:             updated,
		ExpectedAttempts: ping.Attempts,
	})
	if err != nil {
		return "", false, err
	}
	if !recorded {
		return "", false, nil
	}
	return domain.HealthcheckPingExpired, true, nil
}

// resolveTransitionNode finds the node the work actually ran on.
//
// The Agent that held the task is authoritative: a group- or instance-targeted task may be
// executed by any node, and the binding is node-scoped. An unclaimed transition falls back to a
// single explicit node target; a group/instance target has no single node and is skipped.
func (s *Service) resolveTransitionNode(ctx context.Context, transition domain.TaskTransition) (domain.NodeID, bool) {
	if transition.AgentID != nil && *transition.AgentID != "" {
		identity, err := s.store.Agents().GetAgentIdentity(ctx, *transition.AgentID)
		if err == nil && identity.NodeID != "" {
			return identity.NodeID, true
		}
	}
	var unique domain.NodeID
	for _, target := range transition.Targets {
		if target.Type != contract.ScopeTypeNode || target.ID == "" {
			continue
		}
		if unique == "" {
			unique = target.ID
			continue
		}
		if unique != target.ID {
			return "", false
		}
	}
	return unique, unique != ""
}

// validateBindingTarget checks the caller-supplied identifiers before an API call.
func (s *Service) validateBindingTarget(nodeID domain.NodeID, taskType string) error {
	if nodeID == "" {
		return fmt.Errorf("%w: a node id is required", ErrInvalid)
	}
	if err := domain.ValidateHealthcheckTaskType(taskType); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// bindingForWrite loads a binding and authorizes the caller for its node.
func (s *Service) bindingForWrite(ctx context.Context, actor app.Actor, bindingID string) (domain.HealthcheckBinding, error) {
	if bindingID == "" {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: a binding id is required", ErrInvalid)
	}
	binding, err := s.store.Healthchecks().GetBinding(ctx, bindingID)
	if err != nil {
		return domain.HealthcheckBinding{}, mapHealthcheckStoreError(err)
	}
	if err := authorizeNode(ctx, s.store, actor, binding.NodeID, true); err != nil {
		return domain.HealthcheckBinding{}, err
	}
	return binding, nil
}

// authorizeNode enforces the node permission and the caller's node/group scope.
func authorizeNode(ctx context.Context, repos persistence.Repositories, actor app.Actor, nodeID domain.NodeID, write bool) error {
	if actor.Principal.ID == "" || !actor.Principal.IsHuman() {
		return ErrForbidden
	}
	permission := domain.PermissionNodesRead
	if write {
		permission = domain.PermissionNodesWrite
	}
	if !actor.Can(permission) {
		return ErrForbidden
	}
	node, err := repos.Nodes().GetNode(ctx, nodeID)
	if errors.Is(err, persistence.ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("read node: %w", err)
	}
	if actor.HasInstanceScope() {
		return nil
	}
	if !actor.NodeScope().AllowsNode(node.ID, node.NodeGroupID) {
		return ErrForbidden
	}
	return nil
}

// allowedNodeIDs resolves the nodes a scoped caller may see.
func (s *Service) allowedNodeIDs(ctx context.Context, actor app.Actor) ([]domain.NodeID, error) {
	grant := actor.NodeScope()
	if grant.Unrestricted {
		return nil, nil
	}
	page, err := s.store.Nodes().ListNodes(ctx, persistence.NodeFilter{
		Scoped:          true,
		AllowedNodeIDs:  grant.NodeIDs,
		AllowedGroupIDs: grant.GroupIDs,
	}, persistence.Page{Limit: persistence.MaxPageLimit})
	if err != nil {
		return nil, fmt.Errorf("resolve healthcheck node scope: %w", err)
	}
	ids := make([]domain.NodeID, 0, len(page.Items))
	for _, node := range page.Items {
		ids = append(ids, node.ID)
	}
	return ids, nil
}

// auditBinding appends one binding mutation.
func (s *Service) auditBinding(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, binding domain.HealthcheckBinding, detail map[string]any) error {
	payload := map[string]any{
		"binding_id":      binding.ID,
		"node_id":         binding.NodeID,
		"task_type":       binding.TaskType,
		"management_mode": string(binding.Mode),
		"state":           string(binding.State),
		"check_name":      binding.CheckName,
	}
	for key, value := range detail {
		payload[key] = value
	}
	event := domain.AuditEvent{
		Action:      action,
		Outcome:     contract.AuditOutcomeSuccess,
		Actor:       healthcheckAuditActor(actor),
		Target:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: binding.NodeID}},
		Sensitivity: contract.SensitivityInternal,
		Detail:      payload,
	}
	if _, err := s.audit.RecordTx(ctx, repos, event); err != nil {
		return fmt.Errorf("healthchecks: record audit: %w", err)
	}
	return nil
}

// recordPingAlert records the threshold crossing exactly once: on the transition from below the
// threshold to at-or-above it, and on recovery from at-or-above it.
func (s *Service) recordPingAlert(ctx context.Context, repos persistence.Repositories, binding domain.HealthcheckBinding, action string, previousFailures int) error {
	outcome := contract.AuditOutcomeFailure
	if action == domain.AuditActionHealthcheckPingRecovered {
		outcome = contract.AuditOutcomeSuccess
	}
	event := domain.AuditEvent{
		Action:      action,
		Outcome:     outcome,
		Actor:       healthcheckAuditActor(healthcheckSystemActor()),
		Target:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: binding.NodeID}},
		Sensitivity: contract.SensitivityInternal,
		Detail: map[string]any{
			"binding_id":           binding.ID,
			"task_type":            binding.TaskType,
			"check_name":           binding.CheckName,
			"consecutive_failures": binding.ConsecutiveFailures,
			"previous_failures":    previousFailures,
			"failure_threshold":    s.queue.FailureThreshold,
			"last_status_code":     binding.LastStatusCode,
			"error_code":           binding.LastErrorCode,
		},
	}
	if _, err := s.audit.RecordTx(ctx, repos, event); err != nil {
		return fmt.Errorf("record healthcheck alert: %w", err)
	}
	return nil
}

// pauseOrphan pauses a remotely created check whose local binding could not be stored.
func (s *Service) pauseOrphan(ctx context.Context, checkUUID string) {
	// A uuid that already has a live binding is not this caller's orphan: pausing it would
	// modify someone else's check. Only a check with no live binding is safe to compensate.
	pauseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := s.store.Healthchecks().FindLiveBindingByCheck(pauseCtx, checkUUID); !errors.Is(err, persistence.ErrNotFound) {
		if err != nil {
			s.logger.Warn("healthcheck orphan lookup failed")
		}
		return
	}
	if err := s.api.PauseCheck(pauseCtx, checkUUID); err != nil {
		s.logger.Warn("healthcheck orphan could not be paused",
			slog.String("error_code", healthcheckAPIErrorCode(err)))
	}
}

// healthcheckAuditActor projects an application actor into the audit attribution.
func healthcheckAuditActor(actor app.Actor) domain.AuditActor {
	return domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
}

// healthcheckSystemActor attributes scheduler-driven work.
func healthcheckSystemActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindService, ID: "healthchecks"},
	}
}

// requireHealthcheckRead enforces a human caller with the node read permission.
func requireHealthcheckRead(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Principal.IsHuman() {
		return ErrForbidden
	}
	if !actor.Can(domain.PermissionNodesRead) {
		return ErrForbidden
	}
	return nil
}

// sanitizeHealthcheckError collapses an adapter error into one bounded line.
func sanitizeHealthcheckError(err error) string {
	if err == nil {
		return ""
	}
	text := strings.Join(strings.Fields(err.Error()), " ")
	runes := []rune(text)
	const maxErrorRunes = 256
	if len(runes) > maxErrorRunes {
		text = string(runes[:maxErrorRunes])
	}
	return text
}

// healthcheckAPIErrorCode extracts a stable code without exposing a remote body.
func healthcheckAPIErrorCode(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Code != "" {
		return apiErr.Code
	}
	return "api_error"
}

// mapHealthcheckAPIError turns an adapter failure into a stable application error.
func mapHealthcheckAPIError(err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.Code == "endpoint_missing" {
			return fmt.Errorf("%w: %s", ErrNotFound, apiErr.Code)
		}
		return fmt.Errorf("%w: %s", ErrUnavailable, apiErr.Code)
	}
	return fmt.Errorf("%w: %s", ErrUnavailable, sanitizeHealthcheckError(err))
}

// mapHealthcheckStoreError turns a persistence failure into a stable application error.
func mapHealthcheckStoreError(err error) error {
	switch {
	case errors.Is(err, persistence.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, persistence.ErrConflict):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	default:
		return fmt.Errorf("healthchecks storage: %w", err)
	}
}
