// Package notify implements the Control Plane notification pipeline.
//
// It consumes committed events, decides which of them deserve a push, aggregates repeats into one
// alert episode, renders a localized message and delivers it through an adapter. Issue #15 owns the
// pipeline; the adapter interface is deliberately narrow so Gotify is replaceable.
//
// Layering rules this package follows:
//
//   - It is an application service. REST, Web, CLI and MCP adapters call it; it never builds an
//     HTTP request other than the one the notifier adapter emits.
//   - It never writes the event log. Notification work runs on its own sweep, so a notification
//     outage cannot delay, fail or roll back an Agent report.
//   - It stores rendered text before the first attempt. A retry after the event has been pruned
//     sends what was approved, not a re-render of data that may have changed.
//
// The pipeline's guarantees are deliberately bounded and stated:
//
//   - one active alert per (node, alert type, resource); repeats increment a counter;
//   - one recovery notice when an active episode closes, and none for an episode that never opened;
//   - at most MaxAttempts delivery attempts with exponential backoff;
//   - at most MaxPending queued messages; the oldest pending row is expired first, with a reason;
//   - pending messages older than PendingTTL expire even if the notifier never recovers;
//   - events older than EventLookback are not notified (documented operational limit).
package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// ErrForbidden reports a caller without instance-wide notification visibility.
//
// The pipeline has no REST route in the frozen contract yet, so the service is deny-by-default:
// only an instance-scoped human caller may inspect the queue or the failure ledger. #9/#30 mount
// the route and authenticate it; #31 may widen the scope set once group and resource scopes are
// resolved, but this package never widens it silently.
var ErrForbidden = errors.New("notification query is not authorized")

// Config configures the notification service.
type Config struct {
	// Repository is required.
	Repository persistence.NotificationRepository
	// Sender is required. The service never delivers without an explicit adapter.
	Sender Sender
	// Clock supplies pipeline instants. A nil clock uses the system clock in UTC.
	Clock domain.Clock
	// Locale is the language notification text is rendered in. Empty uses the domain fallback;
	// `auto` also resolves to the fallback because a push has no request to negotiate from.
	Locale string
	// Retry bounds delivery attempts. Its zero value uses the documented defaults.
	Retry domain.NotificationRetryPolicy
	// Queue bounds intake, delivery and retention. Its zero value uses the documented defaults.
	Queue domain.NotificationQueuePolicy
}

// Service implements the notification application surface.
type Service struct {
	repository persistence.NotificationRepository
	sender     Sender
	clock      domain.Clock
	locale     string
	retry      domain.NotificationRetryPolicy
	queue      domain.NotificationQueuePolicy
	routes     map[domain.EventType]domain.NotificationRoute
}

var _ app.NotificationService = (*Service)(nil)

// New validates the policy and returns a notification service.
func New(config Config) (*Service, error) {
	if config.Repository == nil {
		return nil, errors.New("notification repository is required")
	}
	if config.Sender == nil {
		return nil, errors.New("notification sender is required")
	}
	if err := validateCatalogs(); err != nil {
		return nil, fmt.Errorf("notification catalogs: %w", err)
	}

	locale := strings.TrimSpace(config.Locale)
	if locale == "" {
		locale = domain.FallbackLocale
	}
	preference, err := domain.NewLocalePreference(locale, domain.StaticLocaleCatalog{})
	if err != nil {
		return nil, fmt.Errorf("notification locale: %w", err)
	}
	resolved := preference.Resolve(nil, domain.StaticLocaleCatalog{})

	retry := config.Retry
	if retry.MaxAttempts == 0 {
		retry = domain.DefaultNotificationRetryPolicy()
	}
	if err := retry.Validate(); err != nil {
		return nil, fmt.Errorf("notification retry policy: %w", err)
	}
	queue := config.Queue
	if queue.MaxPending == 0 {
		queue = domain.DefaultNotificationQueuePolicy()
	}
	if err := queue.Validate(); err != nil {
		return nil, fmt.Errorf("notification queue policy: %w", err)
	}

	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	defaults := domain.DefaultNotificationRoutes()
	routes := make(map[domain.EventType]domain.NotificationRoute, len(defaults))
	for _, route := range defaults {
		routes[route.EventType] = route
	}

	return &Service{
		repository: config.Repository,
		sender:     config.Sender,
		clock:      clock,
		locale:     resolved,
		retry:      retry,
		queue:      queue,
		routes:     routes,
	}, nil
}

// Now reports the service clock. A scheduler uses it to pass the same instant to Process.
func (s *Service) Now() domain.Timestamp {
	return s.clock.Now().UTC()
}

// Process runs one bounded pipeline pass: observe new events, expire overdue queue rows, deliver
// what is due, then prune observation markers.
//
// A delivery failure is not returned as an error: it is recorded on the queue row and in the
// attempt ledger, which is what makes an outage observable instead of an exception. Only a storage
// failure aborts the pass, because continuing would risk acknowledging work that was not stored.
func (s *Service) Process(ctx context.Context, now domain.Timestamp) (domain.NotificationProcessResult, error) {
	var result domain.NotificationProcessResult
	if now.IsZero() {
		return result, errors.New("notification pass instant is required")
	}
	now = now.UTC()

	unseen, err := s.repository.UnseenEvents(ctx, now.Add(-s.queue.EventLookback.Duration()), s.queue.MaxIntakePerRun)
	if err != nil {
		return result, fmt.Errorf("read events for notification: %w", err)
	}
	result.Scanned = len(unseen)
	if len(unseen) > 0 {
		observed := make([]persistence.ObservedEvent, 0, len(unseen))
		for index := range unseen {
			candidate, err := s.candidate(unseen[index].Event)
			if err != nil {
				return result, err
			}
			observed = append(observed, persistence.ObservedEvent{
				UnseenEvent: unseen[index],
				Candidate:   candidate,
			})
		}
		intake, err := s.repository.RecordIntake(ctx, persistence.NotificationIntake{
			RecordedAt: now,
			MaxPending: s.queue.MaxPending,
			Observed:   observed,
		})
		if err != nil {
			return result, fmt.Errorf("record notification intake: %w", err)
		}
		result.Observed = intake.Observed
		result.Queued = intake.Queued
		result.Suppressed = intake.Suppressed
		result.Ignored = intake.Ignored
	}

	expired, err := s.repository.ExpirePending(ctx, now, now.Add(-s.queue.PendingTTL.Duration()))
	if err != nil {
		return result, fmt.Errorf("expire pending notifications: %w", err)
	}
	result.Expired = expired

	due, err := s.repository.DueNotifications(ctx, now, s.queue.MaxDeliveriesPerRun)
	if err != nil {
		return result, fmt.Errorf("read due notifications: %w", err)
	}
	for index := range due {
		state, recorded, err := s.deliver(ctx, &due[index], now)
		if err != nil {
			return result, fmt.Errorf("deliver notification %s: %w", due[index].ID, err)
		}
		if !recorded {
			// Another pass advanced the row between the query and the attempt. The sender was
			// not called a second time, so there is nothing to count.
			result.Skipped++
			continue
		}
		switch state {
		case domain.NotificationDelivered:
			result.Delivered++
		case domain.NotificationPending:
			result.Retried++
		case domain.NotificationFailed:
			result.Failed++
		case domain.NotificationExpired:
			result.Expired++
		default:
			return result, fmt.Errorf("notification %s reached undeclared state %q", due[index].ID, state)
		}
	}

	pruned, err := s.repository.PruneSeenEvents(ctx, now.Add(-s.queue.SeenRetention.Duration()))
	if err != nil {
		return result, fmt.Errorf("prune observation markers: %w", err)
	}
	result.PrunedSeen = pruned
	return result, nil
}

// candidate routes and renders one event.
//
// A nil candidate means the event was observed but not notified: no route, or a severity below the
// route's floor. Both still receive an observation marker, so the scan does not repeat forever.
func (s *Service) candidate(event domain.Event) (*domain.NotificationCandidate, error) {
	if event.NodeID == nil || *event.NodeID == "" {
		return nil, nil
	}
	route, ok := s.routes[event.Type]
	if !ok {
		return nil, nil
	}
	if !route.Admit(event.Severity) {
		return nil, nil
	}
	resourceID := ""
	if event.ResourceID != nil {
		resourceID = *event.ResourceID
	}
	notificationID, err := idgen.UUID()
	if err != nil {
		return nil, fmt.Errorf("generate notification id: %w", err)
	}
	title, message := Render(RenderModel{
		Kind:       route.Kind,
		EventType:  event.Type,
		Severity:   event.Severity,
		NodeID:     *event.NodeID,
		OccurredAt: event.OccurredAt,
		Locale:     s.locale,
	})
	return &domain.NotificationCandidate{
		NotificationID: notificationID,
		DedupKey:       domain.NotificationDedupKey(*event.NodeID, route.AlertType, resourceID),
		EventID:        event.ID,
		NodeID:         *event.NodeID,
		ResourceID:     resourceID,
		EventType:      event.Type,
		AlertType:      route.AlertType,
		Kind:           route.Kind,
		Severity:       event.Severity,
		OccurredAt:     event.OccurredAt,
		Locale:         s.locale,
		Title:          title,
		Message:        message,
	}, nil
}

// deliver sends one notification and records exactly one attempt.
//
// The attempt number is derived from the stored row, and the repository refuses it unless the row
// is still pending at that number. A replayed sweep therefore cannot append a second attempt or
// send a second message for an already-advanced row.
func (s *Service) deliver(ctx context.Context, notification *domain.Notification, now domain.Timestamp) (domain.NotificationState, bool, error) {
	attemptNumber := notification.Attempts + 1
	started := time.Now()
	delivery := s.sender.Send(ctx, OutboundMessage{
		NotificationID: notification.ID,
		Title:          notification.Title,
		Message:        notification.Message,
		Severity:       notification.Severity,
	})
	latency := delivery.Latency
	if latency <= 0 {
		latency = time.Since(started)
	}
	outcome := delivery.Outcome
	if !outcome.IsKnown() {
		// An adapter that cannot say what happened must not be retried blindly. Treating the
		// result as permanent fails closed and leaves the anomaly visible in the ledger.
		outcome = domain.NotificationAttemptPermanentFailure
		delivery.ErrorCode = "invalid_sender_outcome"
		delivery.Err = errors.New("sender returned an undeclared outcome")
	}

	update := persistence.NotificationAttemptUpdate{
		Attempt: domain.NotificationAttempt{
			NotificationID: notification.ID,
			Attempt:        attemptNumber,
			AttemptedAt:    now,
			Outcome:        outcome,
			StatusCode:     delivery.StatusCode,
			ErrorCode:      delivery.ErrorCode,
			LatencyMS:      latency.Milliseconds(),
		},
		LastError: sanitizeErrorText(delivery.Err),
	}

	switch outcome {
	case domain.NotificationAttemptDelivered, domain.NotificationAttemptDuplicate:
		update.NewState = domain.NotificationDelivered
	case domain.NotificationAttemptPermanentFailure:
		update.NewState = domain.NotificationFailed
		update.TerminalReason = domain.NotificationReasonPermanent
	case domain.NotificationAttemptRetryableFailure:
		if attemptNumber >= s.retry.MaxAttempts {
			update.NewState = domain.NotificationFailed
			update.TerminalReason = domain.NotificationReasonRetryExhausted
		} else {
			next := now.Add(s.retry.Delay(attemptNumber))
			update.NewState = domain.NotificationPending
			update.NextAttemptAt = &next
		}
	default:
		return "", false, fmt.Errorf("undeclared sender outcome %q", outcome)
	}

	recorded, err := s.repository.RecordAttempt(ctx, update)
	if err != nil {
		return "", false, err
	}
	return update.NewState, recorded, nil
}

// ListNotifications returns one page for an authorized operator.
func (s *Service) ListNotifications(ctx context.Context, actor app.Actor, filter domain.NotificationFilter, page app.PageRequest) (app.ListResult[domain.Notification], error) {
	if err := authorizeOperator(actor); err != nil {
		return app.ListResult[domain.Notification]{}, err
	}
	descending, err := parseDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.Notification]{}, err
	}
	result, err := s.repository.ListNotifications(ctx, filter, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      page.Limit,
		Descending: descending,
	})
	if err != nil {
		return app.ListResult[domain.Notification]{}, fmt.Errorf("list notifications: %w", err)
	}
	limit := page.Limit
	if limit <= 0 {
		limit = persistence.DefaultPageLimit
	}
	return app.ListResult[domain.Notification]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}

// Status reports queue health for an authorized operator.
func (s *Service) Status(ctx context.Context, actor app.Actor) (domain.NotificationStatus, error) {
	if err := authorizeOperator(actor); err != nil {
		return domain.NotificationStatus{}, err
	}
	status, err := s.repository.Status(ctx)
	if err != nil {
		return domain.NotificationStatus{}, fmt.Errorf("read notification status: %w", err)
	}
	return status, nil
}

// DeliveryAttempts returns one notification's append-only attempt ledger.
func (s *Service) DeliveryAttempts(ctx context.Context, actor app.Actor, notificationID string) ([]domain.NotificationAttempt, error) {
	if err := authorizeOperator(actor); err != nil {
		return nil, err
	}
	attempts, err := s.repository.ListAttempts(ctx, notificationID)
	if err != nil {
		return nil, fmt.Errorf("list notification attempts: %w", err)
	}
	return attempts, nil
}

// authorizeOperator enforces that only an instance-scoped human may read delivery state.
//
// Queue rows contain node identifiers and rendered text but no secret, so an instance-wide operator
// is the narrowest existing scope that can see the whole queue. Group and resource resolution is
// #31's model and is intentionally not guessed here.
func authorizeOperator(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Principal.IsHuman() {
		return ErrForbidden
	}
	if !actor.Can(domain.PermissionNotificationsRead) {
		return ErrForbidden
	}
	if !actor.HasInstanceScope() {
		return ErrForbidden
	}
	return nil
}

// parseDescending maps the declared sort order onto the storage direction.
func parseDescending(order string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "asc", "ascending":
		return false, nil
	case "desc", "descending":
		return true, nil
	default:
		return false, fmt.Errorf("unsupported sort order %q", order)
	}
}

// sanitizeErrorText collapses an adapter error into one bounded line.
//
// Adapters already redact credentials; this is the second boundary. It removes newlines so a
// crafted response cannot forge a second stored line, and bounds the length so a verbose transport
// error cannot exhaust the row or an operator's screen.
func sanitizeErrorText(err error) string {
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
