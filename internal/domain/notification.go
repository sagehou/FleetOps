package domain

import (
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file holds the notification model: what makes a notification routable, how repeats are
// aggregated, how long delivery is retried and what a caller may query afterwards.
//
// Three rules shape it:
//
//  1. Notification is a consumer of the durable event log, never a producer of events. A
//     notification failure must not be able to fail or delay event ingestion, so the pipeline is
//     driven by a sweep over committed events.
//  2. Deduplication is an episode, not a time window. One active alert per
//     (node, alert type, resource) is delivered; repeats are counted on the episode and a
//     recovery event closes it. The next alert for the same key starts a new episode.
//  3. Every retry is bounded and every terminal outcome is a stored, queryable row. There is no
//     unbounded in-memory queue and no silent drop.

// NotificationKind distinguishes a new alert from the recovery that closes an episode.
type NotificationKind string

// Declared notification kinds.
const (
	NotificationKindAlert    NotificationKind = "alert"
	NotificationKindRecovery NotificationKind = "recovery"
)

// IsKnown reports whether the value is a declared kind.
func (k NotificationKind) IsKnown() bool {
	switch k {
	case NotificationKindAlert, NotificationKindRecovery:
		return true
	default:
		return false
	}
}

// NotificationAlertState is the stored state of one alert episode.
//
// It is separate from NotificationState: the episode says whether repeats should be suppressed,
// while the delivery state says whether the outbound message reached the notifier.
type NotificationAlertState string

// Declared episode states.
const (
	NotificationAlertActive    NotificationAlertState = "active"
	NotificationAlertRecovered NotificationAlertState = "recovered"
)

// IsKnown reports whether the value is a declared episode state.
func (s NotificationAlertState) IsKnown() bool {
	switch s {
	case NotificationAlertActive, NotificationAlertRecovered:
		return true
	default:
		return false
	}
}

// NotificationState is the delivery state of one queued message.
//
// pending covers both "never attempted" and "waiting for the next bounded retry"; the attempts
// counter distinguishes them. failed, delivered and expired are terminal.
type NotificationState string

// Declared delivery states.
const (
	NotificationPending   NotificationState = "pending"
	NotificationDelivered NotificationState = "delivered"
	NotificationFailed    NotificationState = "failed"
	NotificationExpired   NotificationState = "expired"
)

// IsKnown reports whether the value is a declared delivery state.
func (s NotificationState) IsKnown() bool {
	switch s {
	case NotificationPending, NotificationDelivered, NotificationFailed, NotificationExpired:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether the state can no longer change.
func (s NotificationState) IsTerminal() bool {
	switch s {
	case NotificationDelivered, NotificationFailed, NotificationExpired:
		return true
	case NotificationPending:
		return false
	default:
		return false
	}
}

// NotificationAttemptOutcome is the observed result of one delivery attempt.
type NotificationAttemptOutcome string

// Declared attempt outcomes.
const (
	// NotificationAttemptDelivered is an accepted push.
	NotificationAttemptDelivered NotificationAttemptOutcome = "delivered"
	// NotificationAttemptDuplicate is the notifier confirming it already holds this message.
	// It is a success: retrying would only repeat the same push.
	NotificationAttemptDuplicate NotificationAttemptOutcome = "duplicate"
	// NotificationAttemptRetryableFailure is a transient failure: network error, timeout, 429
	// or a server-side 5xx. It consumes one attempt from the bounded budget.
	NotificationAttemptRetryableFailure NotificationAttemptOutcome = "retryable_failure"
	// NotificationAttemptPermanentFailure is a configuration or request error that a retry
	// cannot fix, such as a rejected credential or a malformed payload.
	NotificationAttemptPermanentFailure NotificationAttemptOutcome = "permanent_failure"
)

// IsKnown reports whether the value is a declared outcome.
func (o NotificationAttemptOutcome) IsKnown() bool {
	switch o {
	case NotificationAttemptDelivered, NotificationAttemptDuplicate,
		NotificationAttemptRetryableFailure, NotificationAttemptPermanentFailure:
		return true
	default:
		return false
	}
}

// IsFailure reports whether the outcome is a failed attempt.
func (o NotificationAttemptOutcome) IsFailure() bool {
	switch o {
	case NotificationAttemptRetryableFailure, NotificationAttemptPermanentFailure:
		return true
	default:
		return false
	}
}

// Terminal reasons recorded on a failed or expired notification.
const (
	// NotificationReasonPermanent is a failure a retry cannot fix.
	NotificationReasonPermanent = "permanent"
	// NotificationReasonRetryExhausted is a transient failure that outlived the retry budget.
	NotificationReasonRetryExhausted = "retry_exhausted"
	// NotificationReasonTTLExpired is a pending message older than the configured TTL.
	NotificationReasonTTLExpired = "ttl_expired"
	// NotificationReasonQueueFull is a pending message evicted to keep the queue bounded.
	NotificationReasonQueueFull = "queue_full"
)

// Notification bounds. They are byte bounds on rendered text, not on the source event.
const (
	// MaxNotificationTitleLength bounds the rendered title.
	MaxNotificationTitleLength = 256
	// MaxNotificationMessageLength bounds the rendered body.
	MaxNotificationMessageLength = 2048
	// MaxNotificationErrorLength bounds a stored error description.
	MaxNotificationErrorLength = 512
	// MaxNotificationErrorCodeLength bounds a stable error code.
	MaxNotificationErrorCodeLength = 64
	// MaxNotificationDedupKeyLength bounds the canonical episode key.
	MaxNotificationDedupKeyLength = 512
)

// Notification is one queued or delivered push message.
//
// It is a self-contained snapshot: the rendered text is stored so a delivery retry after the
// source event has been pruned still sends exactly what was approved, and so an operator can
// inspect what was sent without replaying an event.
type Notification struct {
	ID             string
	DedupKey       string
	Kind           NotificationKind
	NodeID         NodeID
	ResourceID     string
	EventType      EventType
	Severity       Severity
	EventID        EventID
	Locale         string
	Title          string
	Message        string
	State          NotificationState
	Attempts       int
	NextAttemptAt  *Timestamp
	CreatedAt      Timestamp
	UpdatedAt      Timestamp
	DeliveredAt    *Timestamp
	LastErrorCode  string
	LastError      string
	TerminalReason string
}

// Validate rejects a notification that the store could not deliver or explain.
func (n Notification) Validate() error {
	switch {
	case n.ID == "":
		return errors.New("notification id is required")
	case n.DedupKey == "" || len(n.DedupKey) > MaxNotificationDedupKeyLength:
		return fmt.Errorf("notification dedup key must be 1..%d bytes", MaxNotificationDedupKeyLength)
	case !n.Kind.IsKnown():
		return fmt.Errorf("undeclared notification kind %q", n.Kind)
	case n.NodeID == "":
		return errors.New("notification node id is required")
	case n.EventType == "":
		return errors.New("notification event type is required")
	case SeverityRank(n.Severity) < 0:
		return fmt.Errorf("undeclared notification severity %q", n.Severity)
	case !n.State.IsKnown():
		return fmt.Errorf("undeclared notification state %q", n.State)
	case n.Title == "" || len(n.Title) > MaxNotificationTitleLength:
		return fmt.Errorf("notification title must be 1..%d bytes", MaxNotificationTitleLength)
	case n.Message == "" || len(n.Message) > MaxNotificationMessageLength:
		return fmt.Errorf("notification message must be 1..%d bytes", MaxNotificationMessageLength)
	case n.Locale == "":
		return errors.New("notification locale is required")
	case n.Attempts < 0:
		return fmt.Errorf("notification attempts %d must not be negative", n.Attempts)
	case len(n.LastErrorCode) > MaxNotificationErrorCodeLength:
		return fmt.Errorf("notification error code exceeds %d bytes", MaxNotificationErrorCodeLength)
	case len(n.LastError) > MaxNotificationErrorLength:
		return fmt.Errorf("notification error text exceeds %d bytes", MaxNotificationErrorLength)
	case n.CreatedAt.IsZero() || n.UpdatedAt.IsZero():
		return errors.New("notification timestamps are required")
	case n.State == NotificationPending && n.NextAttemptAt == nil:
		return errors.New("pending notification requires the next attempt instant")
	case n.State == NotificationDelivered && n.DeliveredAt == nil:
		return errors.New("delivered notification requires the delivery instant")
	}
	if n.TerminalReason != "" {
		switch n.TerminalReason {
		case NotificationReasonPermanent, NotificationReasonRetryExhausted,
			NotificationReasonTTLExpired, NotificationReasonQueueFull:
		default:
			return fmt.Errorf("undeclared notification terminal reason %q", n.TerminalReason)
		}
	}
	return nil
}

// NotificationAttempt is one immutable delivery attempt.
//
// Attempts are stored append-only: the queue row says what the current state is, and this ledger
// says how it got there. An operator can therefore audit a failure after the notification has
// reached a terminal state.
type NotificationAttempt struct {
	NotificationID string
	Attempt        int
	AttemptedAt    Timestamp
	Outcome        NotificationAttemptOutcome
	StatusCode     int
	ErrorCode      string
	LatencyMS      int64
}

// Validate rejects an attempt that could not be audited.
func (a NotificationAttempt) Validate() error {
	switch {
	case a.NotificationID == "":
		return errors.New("attempt notification id is required")
	case a.Attempt < 1:
		return fmt.Errorf("attempt number %d must be positive", a.Attempt)
	case a.AttemptedAt.IsZero():
		return errors.New("attempt instant is required")
	case !a.Outcome.IsKnown():
		return fmt.Errorf("undeclared attempt outcome %q", a.Outcome)
	case a.StatusCode < 0:
		return fmt.Errorf("attempt status code %d must not be negative", a.StatusCode)
	case len(a.ErrorCode) > MaxNotificationErrorCodeLength:
		return fmt.Errorf("attempt error code exceeds %d bytes", MaxNotificationErrorCodeLength)
	case a.LatencyMS < 0:
		return fmt.Errorf("attempt latency %dms must not be negative", a.LatencyMS)
	}
	return nil
}

// NotificationFilter is the declared query filter for an operator surface.
type NotificationFilter struct {
	States []NotificationState
	Kinds  []NotificationKind
	NodeID *NodeID
}

// NotificationStatus is the queue health an operator checks.
type NotificationStatus struct {
	Pending       int64
	Delivered     int64
	Failed        int64
	Expired       int64
	OldestPending *Timestamp
	LastFailureAt *Timestamp
}

// NotificationProcessResult reports what one pipeline pass did. It exists so a scheduler can
// publish counters without parsing logs.
type NotificationProcessResult struct {
	Scanned    int
	Observed   int
	Queued     int
	Suppressed int
	Ignored    int
	Delivered  int
	Retried    int
	Failed     int
	Expired    int
	Skipped    int
	PrunedSeen int
}

// NotificationRetryPolicy bounds delivery retries.
//
// The delay doubles after every attempt and is capped, so a long outage produces a slow, bounded
// retry stream rather than a tight loop. MaxAttempts counts the first delivery as attempt one.
type NotificationRetryPolicy struct {
	MaxAttempts int
	BaseDelay   Seconds
	MaxDelay    Seconds
}

// DefaultNotificationRetryPolicy returns the documented defaults.
func DefaultNotificationRetryPolicy() NotificationRetryPolicy {
	return NotificationRetryPolicy{MaxAttempts: 5, BaseDelay: 30, MaxDelay: 1800}
}

// Validate checks the retry bounds before a service starts.
func (p NotificationRetryPolicy) Validate() error {
	switch {
	case p.MaxAttempts < 1:
		return fmt.Errorf("retry attempts %d must be at least 1", p.MaxAttempts)
	case p.BaseDelay < 0:
		return fmt.Errorf("retry base delay %d must not be negative", p.BaseDelay)
	case p.MaxDelay < 0:
		return fmt.Errorf("retry max delay %d must not be negative", p.MaxDelay)
	case p.MaxDelay < p.BaseDelay:
		return fmt.Errorf("retry max delay %d is shorter than the base delay %d", p.MaxDelay, p.BaseDelay)
	}
	return nil
}

// Delay returns the wait after a failed attempt.
//
// Attempt one waits BaseDelay, every further attempt doubles it, and the value never exceeds
// MaxDelay. The function is deterministic: a test can assert the exact schedule, and a
// single-instance Control Plane does not need randomised jitter to avoid synchronised retries.
func (p NotificationRetryPolicy) Delay(attempt int) time.Duration {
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

// NotificationQueuePolicy bounds the work and memory the pipeline may consume.
type NotificationQueuePolicy struct {
	// MaxPending caps stored, undelivered notifications. When it is reached the oldest pending
	// row is expired with reason queue_full, never silently overwritten.
	MaxPending int
	// PendingTTL is how long a message may stay pending before the sweep expires it.
	PendingTTL Seconds
	// MaxIntakePerRun bounds event rows scanned and observed in one pass.
	MaxIntakePerRun int
	// MaxDeliveriesPerRun bounds delivery attempts in one pass.
	MaxDeliveriesPerRun int
	// EventLookback bounds how far back an unobserved event may be. Events older than this are
	// not notified; the value is documented as an operational limit rather than hidden.
	EventLookback Seconds
	// SeenRetention is how long an observation marker is kept. It must cover EventLookback,
	// otherwise a pruned marker could make a still-relevant event look new again.
	SeenRetention Seconds
}

// DefaultNotificationQueuePolicy returns the documented defaults.
func DefaultNotificationQueuePolicy() NotificationQueuePolicy {
	return NotificationQueuePolicy{
		MaxPending:          1000,
		PendingTTL:          24 * 60 * 60,
		MaxIntakePerRun:     200,
		MaxDeliveriesPerRun: 50,
		EventLookback:       24 * 60 * 60,
		SeenRetention:       7 * 24 * 60 * 60,
	}
}

// Validate checks the queue bounds before a service starts.
func (p NotificationQueuePolicy) Validate() error {
	switch {
	case p.MaxPending < 1:
		return fmt.Errorf("pending limit %d must be at least 1", p.MaxPending)
	case p.PendingTTL <= 0:
		return errors.New("pending TTL must be positive")
	case p.MaxIntakePerRun < 1:
		return fmt.Errorf("intake limit %d must be at least 1", p.MaxIntakePerRun)
	case p.MaxDeliveriesPerRun < 1:
		return fmt.Errorf("delivery limit %d must be at least 1", p.MaxDeliveriesPerRun)
	case p.EventLookback <= 0:
		return errors.New("event lookback must be positive")
	case p.SeenRetention <= 0:
		return errors.New("seen retention must be positive")
	case p.SeenRetention < p.EventLookback:
		return fmt.Errorf("seen retention %s is shorter than the event lookback %s",
			p.SeenRetention.Duration(), p.EventLookback.Duration())
	}
	return nil
}

// NotificationRoute maps one declared event type onto an alert episode.
//
// AlertType is the episode key for both an alert and its recovery, so a recovery closes the
// episode its alert opened even though the two events have different types.
type NotificationRoute struct {
	EventType   contract.EventType
	Kind        NotificationKind
	AlertType   contract.EventType
	MinSeverity contract.Severity
}

// Admit reports whether an alert event clears the route's severity floor.
//
// A recovery is never filtered by severity: it only sends anything when an episode is active, and
// the episode is the authority on whether the operator already knows about the problem.
func (r NotificationRoute) Admit(severity Severity) bool {
	if r.Kind == NotificationKindRecovery {
		return true
	}
	rank := SeverityRank(severity)
	return rank >= 0 && rank >= SeverityRank(r.MinSeverity)
}

// DefaultNotificationRoutes is the first-release routing table.
//
// It covers the Issue #15 event families using declared contract event types only. Disk thresholds
// and collection failures are raised by #11/#32 as metric.anomaly.detected, and configuration
// problems as config.drift_detected; no new wire event type is invented here.
func DefaultNotificationRoutes() []NotificationRoute {
	return []NotificationRoute{
		// Agent registration and lifecycle.
		{EventType: contract.EventTypeNodeEnrolled, Kind: NotificationKindAlert, AlertType: contract.EventTypeNodeEnrolled, MinSeverity: contract.SeverityInfo},
		{EventType: contract.EventTypeNodeDisabled, Kind: NotificationKindAlert, AlertType: contract.EventTypeNodeDisabled, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeNodeRetired, Kind: NotificationKindAlert, AlertType: contract.EventTypeNodeRetired, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeAgentRevoked, Kind: NotificationKindAlert, AlertType: contract.EventTypeAgentRevoked, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeAgentSuspended, Kind: NotificationKindAlert, AlertType: contract.EventTypeAgentSuspended, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeAgentRotationDue, Kind: NotificationKindAlert, AlertType: contract.EventTypeAgentRotationDue, MinSeverity: contract.SeverityWarning},

		// Node liveness.
		{EventType: contract.EventTypeNodeUnreachable, Kind: NotificationKindAlert, AlertType: contract.EventTypeNodeUnreachable, MinSeverity: contract.SeverityError},
		{EventType: contract.EventTypeNodeRecovered, Kind: NotificationKindRecovery, AlertType: contract.EventTypeNodeUnreachable, MinSeverity: contract.SeverityInfo},

		// Thresholds, collection failures and drift.
		{EventType: contract.EventTypeMetricAnomalyDetected, Kind: NotificationKindAlert, AlertType: contract.EventTypeMetricAnomalyDetected, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeMetricAnomalyRecovered, Kind: NotificationKindRecovery, AlertType: contract.EventTypeMetricAnomalyDetected, MinSeverity: contract.SeverityInfo},
		{EventType: contract.EventTypeConfigDriftDetected, Kind: NotificationKindAlert, AlertType: contract.EventTypeConfigDriftDetected, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeConfigDriftCleared, Kind: NotificationKindRecovery, AlertType: contract.EventTypeConfigDriftDetected, MinSeverity: contract.SeverityInfo},

		// Watchtower observation (#23). A successful update is evidence, not an incident, so it
		// is not routed: only a failed update, a stopped instance and an instance that stopped
		// scanning are alerts, and each has its own recovery.
		{EventType: contract.EventTypeWatchtowerUpdateFailed, Kind: NotificationKindAlert, AlertType: contract.EventTypeWatchtowerUpdateFailed, MinSeverity: contract.SeverityError},
		{EventType: contract.EventTypeWatchtowerUpdateRecovered, Kind: NotificationKindRecovery, AlertType: contract.EventTypeWatchtowerUpdateFailed, MinSeverity: contract.SeverityInfo},
		{EventType: contract.EventTypeWatchtowerInactive, Kind: NotificationKindAlert, AlertType: contract.EventTypeWatchtowerInactive, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeWatchtowerActivityResumed, Kind: NotificationKindRecovery, AlertType: contract.EventTypeWatchtowerInactive, MinSeverity: contract.SeverityInfo},
		{EventType: contract.EventTypeWatchtowerInstanceExited, Kind: NotificationKindAlert, AlertType: contract.EventTypeWatchtowerInstanceExited, MinSeverity: contract.SeverityError},
		{EventType: contract.EventTypeWatchtowerInstanceRecovered, Kind: NotificationKindRecovery, AlertType: contract.EventTypeWatchtowerInstanceExited, MinSeverity: contract.SeverityInfo},

		// Task and approval outcomes.
		{EventType: contract.EventTypeTaskFailed, Kind: NotificationKindAlert, AlertType: contract.EventTypeTaskFailed, MinSeverity: contract.SeverityError},
		{EventType: contract.EventTypeTaskUnknown, Kind: NotificationKindAlert, AlertType: contract.EventTypeTaskUnknown, MinSeverity: contract.SeverityError},
		{EventType: contract.EventTypeApprovalExpired, Kind: NotificationKindAlert, AlertType: contract.EventTypeApprovalExpired, MinSeverity: contract.SeverityWarning},
		{EventType: contract.EventTypeApprovalRejected, Kind: NotificationKindAlert, AlertType: contract.EventTypeApprovalRejected, MinSeverity: contract.SeverityWarning},

		// Export and backup failures.
		{EventType: contract.EventTypeExportFailed, Kind: NotificationKindAlert, AlertType: contract.EventTypeExportFailed, MinSeverity: contract.SeverityError},
		{EventType: contract.EventTypeBackupFailed, Kind: NotificationKindAlert, AlertType: contract.EventTypeBackupFailed, MinSeverity: contract.SeverityError},
	}
}

// NotificationDedupKey builds the canonical episode key.
//
// The separator is a unit separator rather than a hyphen because node, type and resource values
// are external identifiers: a delimiter that can appear inside a value would let two different
// episodes collide.
func NotificationDedupKey(nodeID NodeID, alertType contract.EventType, resourceID string) string {
	return nodeID + "\x1f" + string(alertType) + "\x1f" + resourceID
}

// NotificationCandidate is one routed event, ready to be stored.
//
// It is the output of the pure routing/rendering step; the repository only applies it. Keeping
// the decision outside the store is what makes "a repeat is suppressed, a recovery closes the
// episode" testable without a database.
type NotificationCandidate struct {
	NotificationID string
	DedupKey       string
	EventID        EventID
	NodeID         NodeID
	ResourceID     string
	EventType      EventType
	AlertType      EventType
	Kind           NotificationKind
	Severity       Severity
	OccurredAt     Timestamp
	Locale         string
	Title          string
	Message        string
}

// Validate rejects a candidate whose episode key or rendered text could not be stored.
func (c NotificationCandidate) Validate() error {
	switch {
	case c.NotificationID == "":
		return errors.New("candidate notification id is required")
	case c.DedupKey == "" || len(c.DedupKey) > MaxNotificationDedupKeyLength:
		return fmt.Errorf("candidate dedup key must be 1..%d bytes", MaxNotificationDedupKeyLength)
	case c.EventID == "":
		return errors.New("candidate event id is required")
	case c.NodeID == "":
		return errors.New("candidate node id is required")
	case c.EventType == "" || c.AlertType == "":
		return errors.New("candidate event type and alert type are required")
	case !c.Kind.IsKnown():
		return fmt.Errorf("undeclared candidate kind %q", c.Kind)
	case SeverityRank(c.Severity) < 0:
		return fmt.Errorf("undeclared candidate severity %q", c.Severity)
	case c.OccurredAt.IsZero():
		return errors.New("candidate occurrence instant is required")
	case c.Locale == "":
		return errors.New("candidate locale is required")
	case c.Title == "" || len(c.Title) > MaxNotificationTitleLength:
		return fmt.Errorf("candidate title must be 1..%d bytes", MaxNotificationTitleLength)
	case c.Message == "" || len(c.Message) > MaxNotificationMessageLength:
		return fmt.Errorf("candidate message must be 1..%d bytes", MaxNotificationMessageLength)
	}
	if want := NotificationDedupKey(c.NodeID, c.AlertType, c.ResourceID); c.DedupKey != want {
		return errors.New("candidate dedup key does not match its node, alert type and resource")
	}
	return nil
}

// SeverityRank orders the declared severities. Unknown input ranks below info.
func SeverityRank(severity Severity) int {
	switch severity {
	case contract.SeverityInfo:
		return 0
	case contract.SeverityWarning:
		return 1
	case contract.SeverityError:
		return 2
	case contract.SeverityCritical:
		return 3
	default:
		return -1
	}
}

// MaxSeverity returns the more severe of two declared values.
//
// An alert episode keeps the highest severity it has observed, so a repeat that escalates a
// warning to an error is not hidden by the earlier value.
func MaxSeverity(left, right Severity) Severity {
	if SeverityRank(right) > SeverityRank(left) {
		return right
	}
	return left
}
