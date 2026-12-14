package domain

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file holds the Healthchecks.io model (Issue #27).
//
// Three rules shape it:
//
//  1. A binding is the durable association between one node's task type and exactly one
//     Healthchecks check. It records how the check is managed (created by FleetOps or linked from
//     an existing check) and its last observed state. The API key is never part of any value here:
//     the adapter reads it from a Secret file on every request.
//  2. A ping is a queued, durable check-in. Task transitions only enqueue; the delivery pass calls
//     the external service. An outage therefore cannot fail or delay the Task Engine.
//  3. Every retry is bounded, every terminal outcome is stored, and a repeated transition is
//     deduplicated by its exact committed instant instead of sending the same check-in twice.

// HealthcheckManagementMode records who owns the remote check.
type HealthcheckManagementMode string

// Declared management modes.
const (
	// HealthcheckManaged is a check FleetOps created. FleetOps may pause it when its node is
	// disabled; it never deletes it.
	HealthcheckManaged HealthcheckManagementMode = "managed"
	// HealthcheckLinked is an existing check the operator bound. FleetOps never rewrites its
	// name, period, grace window or history; unbinding is local only.
	HealthcheckLinked HealthcheckManagementMode = "linked"
)

// IsKnown reports whether the value is a declared management mode.
func (m HealthcheckManagementMode) IsKnown() bool {
	switch m {
	case HealthcheckManaged, HealthcheckLinked:
		return true
	default:
		return false
	}
}

// HealthcheckBindingState is the local state of one binding.
type HealthcheckBindingState string

// Declared binding states.
const (
	// HealthcheckBindingActive is a binding whose task transitions are pinged.
	HealthcheckBindingActive HealthcheckBindingState = "active"
	// HealthcheckBindingPaused is kept locally but is not pinged. A managed check is paused on
	// the remote side; a linked check may be paused by its owner.
	HealthcheckBindingPaused HealthcheckBindingState = "paused"
	// HealthcheckBindingUnbound is retained as history. The check is never deleted and a later
	// bind may reuse it.
	HealthcheckBindingUnbound HealthcheckBindingState = "unbound"
)

// IsKnown reports whether the value is a declared binding state.
func (s HealthcheckBindingState) IsKnown() bool {
	switch s {
	case HealthcheckBindingActive, HealthcheckBindingPaused, HealthcheckBindingUnbound:
		return true
	default:
		return false
	}
}

// HealthcheckPingKind is the check-in variant sent to Healthchecks.
type HealthcheckPingKind string

// Declared ping kinds. Healthchecks exposes success at the bare ping URL and the other two as
// path suffixes.
const (
	// HealthcheckPingStart announces that work started.
	HealthcheckPingStart HealthcheckPingKind = "start"
	// HealthcheckPingSuccess announces a successful terminal state.
	HealthcheckPingSuccess HealthcheckPingKind = "success"
	// HealthcheckPingFail announces a failed, cancelled, expired or uncertain outcome. An
	// uncertain outcome is never reported as success.
	HealthcheckPingFail HealthcheckPingKind = "fail"
)

// IsKnown reports whether the value is a declared ping kind.
func (k HealthcheckPingKind) IsKnown() bool {
	switch k {
	case HealthcheckPingStart, HealthcheckPingSuccess, HealthcheckPingFail:
		return true
	default:
		return false
	}
}

// Suffix returns the path suffix Healthchecks expects for the kind.
func (k HealthcheckPingKind) Suffix() string {
	switch k {
	case HealthcheckPingStart:
		return "/start"
	case HealthcheckPingFail:
		return "/fail"
	default:
		return ""
	}
}

// HealthcheckPingKindForTaskStatus maps a task state to the check-in it produces.
//
// The mapping is conservative: only `succeeded` may report success. `partially_succeeded`,
// `cancelled`, `expired` and `unknown` all report failure, because a dead-man's switch that
// reports success for unconfirmed work is worse than one that reports a failure.
func HealthcheckPingKindForTaskStatus(status TaskStatus) (HealthcheckPingKind, bool) {
	switch status {
	case contract.TaskStatusRunning:
		return HealthcheckPingStart, true
	case contract.TaskStatusSucceeded:
		return HealthcheckPingSuccess, true
	case contract.TaskStatusFailed, contract.TaskStatusCancelled,
		contract.TaskStatusUnknown, contract.TaskStatusExpired,
		contract.TaskStatusPartiallySucceeded:
		return HealthcheckPingFail, true
	default:
		return "", false
	}
}

// HealthcheckPingState is the delivery state of one queued ping.
type HealthcheckPingState string

// Declared ping states.
const (
	// HealthcheckPingPending covers both "not attempted yet" and "waiting for a bounded retry".
	HealthcheckPingPending HealthcheckPingState = "pending"
	// HealthcheckPingDelivered is a terminal success.
	HealthcheckPingDelivered HealthcheckPingState = "delivered"
	// HealthcheckPingFailed exhausted the retry budget or hit a permanent error.
	HealthcheckPingFailed HealthcheckPingState = "failed"
	// HealthcheckPingExpired was not delivered before its TTL, was evicted by the queue bound,
	// or was cancelled because its binding was paused or unbound.
	HealthcheckPingExpired HealthcheckPingState = "expired"
)

// IsKnown reports whether the value is a declared ping state.
func (s HealthcheckPingState) IsKnown() bool {
	switch s {
	case HealthcheckPingPending, HealthcheckPingDelivered, HealthcheckPingFailed, HealthcheckPingExpired:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether the state can no longer change.
func (s HealthcheckPingState) IsTerminal() bool {
	switch s {
	case HealthcheckPingDelivered, HealthcheckPingFailed, HealthcheckPingExpired:
		return true
	default:
		return false
	}
}

// HealthcheckAttemptOutcome is the observed result of one ping attempt.
type HealthcheckAttemptOutcome string

// Declared attempt outcomes.
const (
	// HealthcheckAttemptDelivered is an accepted check-in. A 409 is treated as delivered because
	// repeating an identical check-in is harmless.
	HealthcheckAttemptDelivered HealthcheckAttemptOutcome = "delivered"
	// HealthcheckAttemptRetryableFailure is a network error, timeout, 429 or 5xx.
	HealthcheckAttemptRetryableFailure HealthcheckAttemptOutcome = "retryable_failure"
	// HealthcheckAttemptPermanentFailure is a rejected credential, a missing check or a malformed
	// request that a retry cannot fix.
	HealthcheckAttemptPermanentFailure HealthcheckAttemptOutcome = "permanent_failure"
)

// IsKnown reports whether the value is a declared outcome.
func (o HealthcheckAttemptOutcome) IsKnown() bool {
	switch o {
	case HealthcheckAttemptDelivered, HealthcheckAttemptRetryableFailure,
		HealthcheckAttemptPermanentFailure:
		return true
	default:
		return false
	}
}

// IsFailure reports whether the outcome is a failed attempt.
func (o HealthcheckAttemptOutcome) IsFailure() bool {
	return o == HealthcheckAttemptRetryableFailure || o == HealthcheckAttemptPermanentFailure
}

// Terminal reasons recorded on a failed or expired ping.
const (
	// HealthcheckReasonPermanent is a failure a retry cannot fix.
	HealthcheckReasonPermanent = "permanent"
	// HealthcheckReasonRetryExhausted is a transient failure that outlived the retry budget.
	HealthcheckReasonRetryExhausted = "retry_exhausted"
	// HealthcheckReasonTTLExpired is a pending ping older than the configured TTL.
	HealthcheckReasonTTLExpired = "ttl_expired"
	// HealthcheckReasonQueueFull is the oldest pending ping evicted to keep the queue bounded.
	HealthcheckReasonQueueFull = "queue_full"
	// HealthcheckReasonBindingUnbound explains pings cancelled by an unbind.
	HealthcheckReasonBindingUnbound = "binding_unbound"
	// HealthcheckReasonBindingPaused explains pings cancelled by a pause.
	HealthcheckReasonBindingPaused = "binding_paused"
)

// Bounds on stored health-check values.
const (
	// MaxHealthcheckCheckUUIDLength bounds the stored check identifier.
	MaxHealthcheckCheckUUIDLength = 64
	// MaxHealthcheckCheckNameLength bounds the remote check name.
	MaxHealthcheckCheckNameLength = 256
	// MaxHealthcheckTaskTypeLength bounds a bound task type.
	MaxHealthcheckTaskTypeLength = 128
	// MaxHealthcheckPingURLNameLength bounds the stored ping URL.
	MaxHealthcheckPingURLNameLength = 2048
	// MaxHealthcheckDedupKeyLength bounds the canonical ping key.
	MaxHealthcheckDedupKeyLength = 512
	// MaxHealthcheckErrorCodeLength bounds a stable error code.
	MaxHealthcheckErrorCodeLength = 64
	// MaxHealthcheckErrorLength bounds a stored error description.
	MaxHealthcheckErrorLength = 512
)

// HealthcheckBinding is one node/task-type association with a remote check.
//
// The API key and the API base URL are deliberately absent: the adapter reads its credential from
// a Secret file and its base URL from configuration, so a diagnostic dump of a binding can never
// contain either.
type HealthcheckBinding struct {
	ID              string
	CheckUUID       string
	CheckName       string
	NodeID          NodeID
	TaskType        string
	Mode            HealthcheckManagementMode
	State           HealthcheckBindingState
	PingURL         string
	PeriodSeconds   int
	GraceSeconds    int
	CreatedAt       Timestamp
	UpdatedAt       Timestamp
	LastPingAt      *Timestamp
	LastPingKind    HealthcheckPingKind
	LastPingOutcome HealthcheckAttemptOutcome
	LastStatusCode  int
	LastLatencyMS   int64
	// ConsecutiveFailures counts terminal ping failures since the last delivered ping. It is
	// reset by a success, never by a scheduled retry.
	ConsecutiveFailures int
	LastErrorCode       string
	LastError           string
}

// Validate rejects a binding the store could not explain.
func (b HealthcheckBinding) Validate() error {
	switch {
	case b.ID == "":
		return errors.New("healthcheck binding id is required")
	case !healthcheckCheckUUIDPattern.MatchString(b.CheckUUID):
		return fmt.Errorf("healthcheck check uuid must be 1..%d safe characters", MaxHealthcheckCheckUUIDLength)
	case b.CheckName == "" || len(b.CheckName) > MaxHealthcheckCheckNameLength:
		return fmt.Errorf("healthcheck check name must be 1..%d bytes", MaxHealthcheckCheckNameLength)
	case b.NodeID == "":
		return errors.New("healthcheck binding node id is required")
	case !healthcheckTaskTypePattern.MatchString(b.TaskType):
		return fmt.Errorf("healthcheck task type must be 1..%d dotted identifier characters", MaxHealthcheckTaskTypeLength)
	case !b.Mode.IsKnown():
		return fmt.Errorf("undeclared healthcheck management mode %q", b.Mode)
	case !b.State.IsKnown():
		return fmt.Errorf("undeclared healthcheck binding state %q", b.State)
	case !healthcheckPingURLValid(b.PingURL):
		return fmt.Errorf("healthcheck ping url must be an http(s) URL of at most %d bytes", MaxHealthcheckPingURLNameLength)
	case b.PeriodSeconds < 0:
		return fmt.Errorf("healthcheck period %d must not be negative", b.PeriodSeconds)
	case b.GraceSeconds < 0:
		return fmt.Errorf("healthcheck grace %d must not be negative", b.GraceSeconds)
	case b.CreatedAt.IsZero() || b.UpdatedAt.IsZero():
		return errors.New("healthcheck binding timestamps are required")
	case b.LastPingKind != "" && !b.LastPingKind.IsKnown():
		return fmt.Errorf("undeclared healthcheck last ping kind %q", b.LastPingKind)
	case b.LastPingOutcome != "" && !b.LastPingOutcome.IsKnown():
		return fmt.Errorf("undeclared healthcheck last ping outcome %q", b.LastPingOutcome)
	case b.LastStatusCode < 0:
		return fmt.Errorf("healthcheck last status code %d must not be negative", b.LastStatusCode)
	case b.LastLatencyMS < 0:
		return fmt.Errorf("healthcheck last latency %dms must not be negative", b.LastLatencyMS)
	case b.ConsecutiveFailures < 0:
		return fmt.Errorf("healthcheck consecutive failures %d must not be negative", b.ConsecutiveFailures)
	case len(b.LastErrorCode) > MaxHealthcheckErrorCodeLength:
		return fmt.Errorf("healthcheck error code exceeds %d bytes", MaxHealthcheckErrorCodeLength)
	case len(b.LastError) > MaxHealthcheckErrorLength:
		return fmt.Errorf("healthcheck error text exceeds %d bytes", MaxHealthcheckErrorLength)
	}
	return nil
}

// Binds reports whether the binding currently accepts task transitions.
func (b HealthcheckBinding) Binds() bool {
	return b.State == HealthcheckBindingActive
}

// HealthcheckPing is one durable check-in.
type HealthcheckPing struct {
	ID             string
	DedupKey       string
	BindingID      string
	CheckUUID      string
	NodeID         NodeID
	TaskID         TaskID
	TaskType       string
	Kind           HealthcheckPingKind
	State          HealthcheckPingState
	Attempts       int
	NextAttemptAt  *Timestamp
	CreatedAt      Timestamp
	UpdatedAt      Timestamp
	DeliveredAt    *Timestamp
	StatusCode     int
	LatencyMS      int64
	LastErrorCode  string
	LastError      string
	TerminalReason string
}

// Validate rejects a ping the store could not deliver or explain.
func (p HealthcheckPing) Validate() error {
	switch {
	case p.ID == "":
		return errors.New("healthcheck ping id is required")
	case p.DedupKey == "" || len(p.DedupKey) > MaxHealthcheckDedupKeyLength:
		return fmt.Errorf("healthcheck ping dedup key must be 1..%d bytes", MaxHealthcheckDedupKeyLength)
	case p.BindingID == "":
		return errors.New("healthcheck ping binding id is required")
	case !healthcheckCheckUUIDPattern.MatchString(p.CheckUUID):
		return fmt.Errorf("healthcheck ping check uuid must be 1..%d safe characters", MaxHealthcheckCheckUUIDLength)
	case p.NodeID == "":
		return errors.New("healthcheck ping node id is required")
	case p.TaskID == "":
		return errors.New("healthcheck ping task id is required")
	case !healthcheckTaskTypePattern.MatchString(p.TaskType):
		return errors.New("healthcheck ping task type is invalid")
	case !p.Kind.IsKnown():
		return fmt.Errorf("undeclared healthcheck ping kind %q", p.Kind)
	case !p.State.IsKnown():
		return fmt.Errorf("undeclared healthcheck ping state %q", p.State)
	case p.Attempts < 0:
		return fmt.Errorf("healthcheck ping attempts %d must not be negative", p.Attempts)
	case p.CreatedAt.IsZero() || p.UpdatedAt.IsZero():
		return errors.New("healthcheck ping timestamps are required")
	case p.StatusCode < 0:
		return fmt.Errorf("healthcheck ping status code %d must not be negative", p.StatusCode)
	case p.LatencyMS < 0:
		return fmt.Errorf("healthcheck ping latency %dms must not be negative", p.LatencyMS)
	case len(p.LastErrorCode) > MaxHealthcheckErrorCodeLength:
		return fmt.Errorf("healthcheck ping error code exceeds %d bytes", MaxHealthcheckErrorCodeLength)
	case len(p.LastError) > MaxHealthcheckErrorLength:
		return fmt.Errorf("healthcheck ping error text exceeds %d bytes", MaxHealthcheckErrorLength)
	case p.State == HealthcheckPingPending && p.NextAttemptAt == nil:
		return errors.New("pending healthcheck ping requires the next attempt instant")
	case p.State != HealthcheckPingPending && p.NextAttemptAt != nil:
		return errors.New("terminal healthcheck ping must not carry a next attempt instant")
	case p.State == HealthcheckPingDelivered && p.DeliveredAt == nil:
		return errors.New("delivered healthcheck ping requires the delivery instant")
	case p.State != HealthcheckPingDelivered && p.DeliveredAt != nil:
		return errors.New("non-delivered healthcheck ping must not carry a delivery instant")
	}
	if p.TerminalReason != "" {
		switch p.TerminalReason {
		case HealthcheckReasonPermanent, HealthcheckReasonRetryExhausted,
			HealthcheckReasonTTLExpired, HealthcheckReasonQueueFull,
			HealthcheckReasonBindingUnbound, HealthcheckReasonBindingPaused:
		default:
			return fmt.Errorf("undeclared healthcheck terminal reason %q", p.TerminalReason)
		}
	}
	if p.State != HealthcheckPingPending && p.State != HealthcheckPingDelivered && p.TerminalReason == "" {
		return errors.New("a failed or expired healthcheck ping requires a terminal reason")
	}
	return nil
}

// HealthcheckCheck is the remote check snapshot the adapter read or created.
type HealthcheckCheck struct {
	UUID          string
	Name          string
	PingURL       string
	Status        string
	PeriodSeconds int
	GraceSeconds  int
	LastPingAt    *Timestamp
}

// IsPaused reports whether the remote check is paused.
func (c HealthcheckCheck) IsPaused() bool {
	return strings.EqualFold(strings.TrimSpace(c.Status), "paused")
}

// HealthcheckCheckInput is one create request. It never carries an API token.
type HealthcheckCheckInput struct {
	Name          string
	PeriodSeconds int
	GraceSeconds  int
}

// HealthcheckCreateInput is one managed-check creation request.
type HealthcheckCreateInput struct {
	NodeID        NodeID
	TaskType      string
	CheckName     string
	PeriodSeconds int
	GraceSeconds  int
}

// HealthcheckBindInput is one existing-check binding request.
type HealthcheckBindInput struct {
	NodeID    NodeID
	TaskType  string
	CheckUUID string
}

// HealthcheckBindingFilter is the declared binding list filter.
type HealthcheckBindingFilter struct {
	NodeID *NodeID
	States []HealthcheckBindingState
	// Scoped restricts the read to AllowedNodeIDs. An empty scoped list returns nothing, never
	// everything.
	Scoped         bool
	Unrestricted   bool
	AllowedNodeIDs []NodeID
}

// HealthcheckPingFilter is the declared ping list filter.
type HealthcheckPingFilter struct {
	BindingID *string
	NodeID    *NodeID
	States    []HealthcheckPingState
}

// HealthcheckStatus is the integration health an operator checks.
type HealthcheckStatus struct {
	ManagedBindings  int64
	LinkedBindings   int64
	ActiveBindings   int64
	PausedBindings   int64
	UnboundBindings  int64
	PendingPings     int64
	DeliveredPings   int64
	FailedPings      int64
	ExpiredPings     int64
	AlertingBindings int64
	OldestPending    *Timestamp
	LastDeliveredAt  *Timestamp
	LastFailureAt    *Timestamp
}

// HealthcheckProcessResult reports what one delivery pass did.
type HealthcheckProcessResult struct {
	BindingsChecked int
	Paused          int
	Unbound         int
	PendingExpired  int
	PingsAttempted  int
	Delivered       int
	Retried         int
	Failed          int
	Expired         int
	Skipped         int
	Alerts          int
}

// HealthcheckRetryPolicy bounds check-in retries.
type HealthcheckRetryPolicy struct {
	MaxAttempts int
	BaseDelay   Seconds
	MaxDelay    Seconds
}

// DefaultHealthcheckRetryPolicy returns the documented defaults.
func DefaultHealthcheckRetryPolicy() HealthcheckRetryPolicy {
	return HealthcheckRetryPolicy{MaxAttempts: 5, BaseDelay: 30, MaxDelay: 1800}
}

// Validate checks the retry bounds before a service starts.
func (p HealthcheckRetryPolicy) Validate() error {
	switch {
	case p.MaxAttempts < 1:
		return fmt.Errorf("healthcheck retry attempts %d must be at least 1", p.MaxAttempts)
	case p.BaseDelay < 0:
		return fmt.Errorf("healthcheck retry base delay %d must not be negative", p.BaseDelay)
	case p.MaxDelay < 0:
		return fmt.Errorf("healthcheck retry max delay %d must not be negative", p.MaxDelay)
	case p.MaxDelay < p.BaseDelay:
		return fmt.Errorf("healthcheck retry max delay %d is shorter than the base delay %d", p.MaxDelay, p.BaseDelay)
	}
	return nil
}

// Delay returns the wait after a failed attempt. It mirrors the notification pipeline: the first
// retry waits BaseDelay, every further one doubles it, and the value never exceeds MaxDelay.
func (p HealthcheckRetryPolicy) Delay(attempt int) time.Duration {
	base := p.BaseDelay.Duration()
	if base <= 0 {
		return 0
	}
	limit := p.MaxDelay.Duration()
	delay := base
	for current := 1; current < attempt; current++ {
		if delay >= limit {
			break
		}
		delay *= 2
	}
	if delay > limit {
		delay = limit
	}
	return delay
}

// HealthcheckQueuePolicy bounds the work one pass may consume.
type HealthcheckQueuePolicy struct {
	MaxPending        int
	PendingTTL        Seconds
	MaxPingsPerRun    int
	MaxBindingsPerRun int
	FailureThreshold  int
}

// DefaultHealthcheckQueuePolicy returns the documented defaults.
func DefaultHealthcheckQueuePolicy() HealthcheckQueuePolicy {
	return HealthcheckQueuePolicy{
		MaxPending:        1000,
		PendingTTL:        24 * 60 * 60,
		MaxPingsPerRun:    50,
		MaxBindingsPerRun: 200,
		FailureThreshold:  3,
	}
}

// Validate checks the queue bounds before a service starts.
func (p HealthcheckQueuePolicy) Validate() error {
	switch {
	case p.MaxPending < 1:
		return fmt.Errorf("healthcheck pending limit %d must be at least 1", p.MaxPending)
	case p.PendingTTL <= 0:
		return errors.New("healthcheck pending TTL must be positive")
	case p.MaxPingsPerRun < 1:
		return fmt.Errorf("healthcheck delivery limit %d must be at least 1", p.MaxPingsPerRun)
	case p.MaxBindingsPerRun < 1:
		return fmt.Errorf("healthcheck binding limit %d must be at least 1", p.MaxBindingsPerRun)
	case p.FailureThreshold < 1:
		return fmt.Errorf("healthcheck failure threshold %d must be at least 1", p.FailureThreshold)
	}
	return nil
}

// HealthcheckDedupKey builds the canonical key for one committed task transition.
//
// The exact transition instant is part of the key: a repeated report of the same terminal state
// does not advance the task row and therefore produces the same key, while a second attempt of
// the same task legitimately produces a new one. The separator is a unit separator so an
// identifier containing a visible delimiter cannot collide with another ping.
func HealthcheckDedupKey(bindingID string, taskID TaskID, kind HealthcheckPingKind, at Timestamp) string {
	return bindingID + "\x1f" + taskID + "\x1f" + string(kind) + "\x1f" + at.UTC().Format(time.RFC3339Nano)
}

// HealthcheckPingForTransition builds the queued check-in for one transition.
//
// A binding that is not active, or a status with no check-in, returns false. The caller never
// guesses a ping: an unconfigured task or a non-execution state has no observable effect.
func HealthcheckPingForTransition(binding HealthcheckBinding, transition TaskTransition) (HealthcheckPing, bool) {
	if !binding.Binds() {
		return HealthcheckPing{}, false
	}
	if transition.TaskID == "" || transition.TaskType == "" || transition.OccurredAt.IsZero() {
		return HealthcheckPing{}, false
	}
	kind, ok := HealthcheckPingKindForTaskStatus(transition.Status)
	if !ok {
		return HealthcheckPing{}, false
	}
	return HealthcheckPing{
		DedupKey:  HealthcheckDedupKey(binding.ID, transition.TaskID, kind, transition.OccurredAt),
		BindingID: binding.ID,
		CheckUUID: binding.CheckUUID,
		NodeID:    binding.NodeID,
		TaskID:    transition.TaskID,
		TaskType:  transition.TaskType,
		Kind:      kind,
	}, true
}

// TaskTransition is one committed Task Engine state change.
//
// Observers receive it after the state change and its audit record have committed. An observer
// must therefore never change the task, and a failure to observe is not a task failure.
type TaskTransition struct {
	TaskID     TaskID
	TaskType   string
	From       TaskStatus
	Status     TaskStatus
	Trigger    string
	AgentID    *AgentIdentityID
	Targets    []ResourceScope
	OccurredAt Timestamp
}

// TaskTransitionObserver receives committed task transitions.
//
// An implementation must return promptly: it runs on the request path after commit. It must not
// call an external service inline and must not panic; the Task Engine bounds the call and records
// a panic as an operational warning rather than a task failure.
type TaskTransitionObserver interface {
	TaskTransitioned(ctx context.Context, transition TaskTransition)
}

// Healthcheck audit actions. They are stable machine values; the audit service owns redaction.
const (
	AuditActionHealthcheckCheckCreated  = "healthcheck.check.created"
	AuditActionHealthcheckCheckBound    = "healthcheck.check.bound"
	AuditActionHealthcheckCheckUnbound  = "healthcheck.check.unbound"
	AuditActionHealthcheckCheckPaused   = "healthcheck.check.paused"
	AuditActionHealthcheckPingFailed    = "healthcheck.ping.failed"
	AuditActionHealthcheckPingRecovered = "healthcheck.ping.recovered"
)

// Patterns. The check UUID is allowed to be a Healthchecks UUID or a self-hosted identifier; it
// is path-escaped by the adapter and never concatenated unescaped into a URL.
var (
	healthcheckCheckUUIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	healthcheckTaskTypePattern  = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,127}$`)
)

// ValidateHealthcheckCheckUUID checks a remote check identifier before an API call or a store.
func ValidateHealthcheckCheckUUID(checkUUID string) error {
	if !healthcheckCheckUUIDPattern.MatchString(checkUUID) {
		return fmt.Errorf("healthcheck check uuid must be 1..%d safe characters", MaxHealthcheckCheckUUIDLength)
	}
	return nil
}

// ValidateHealthcheckTaskType checks the task type a binding routes.
func ValidateHealthcheckTaskType(taskType string) error {
	if !healthcheckTaskTypePattern.MatchString(taskType) {
		return fmt.Errorf("healthcheck task type must be 1..%d dotted identifier characters", MaxHealthcheckTaskTypeLength)
	}
	return nil
}

// ValidateHealthcheckCheckName checks a remote check name before an API call or a store.
func ValidateHealthcheckCheckName(name string) error {
	if name == "" || len(name) > MaxHealthcheckCheckNameLength {
		return fmt.Errorf("healthcheck check name must be 1..%d bytes", MaxHealthcheckCheckNameLength)
	}
	return nil
}

// healthcheckPingURLValid rejects a URL that a check-in must never use.
//
// The domain deliberately does not parse URLs (its import allowlist forbids net/url). The client
// performs the authoritative parse; this is the cheap shape check that keeps a malformed value
// out of storage.
func healthcheckPingURLValid(raw string) bool {
	if raw == "" || len(raw) > MaxHealthcheckPingURLNameLength {
		return false
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	return strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://")
}
