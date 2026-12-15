package notify

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
)

// NotifyLegalHoldReview sends one 90-day Legal Hold review reminder.
//
// Issue #49 requires the reminder to travel through the #15 notification pipeline. The ordinary
// event queue is node-scoped (an episode key starts with a node id), while an Export ID is
// instance-scoped, so this method reuses the pipeline's reviewed catalogs, locale resolution and
// sender adapter without inventing a fake node. The reminder is advisory: it carries the Export ID,
// the due instant and the holder id, never package content or a free-form reason.
//
// The caller records the review marker only after this returns nil. A retryable or permanent
// sender result is returned as an error, so a temporary Gotify outage is retried by the next
// maintenance sweep instead of silently losing the reminder.
func (s *Service) NotifyLegalHoldReview(ctx context.Context, export domain.Export) error {
	if export.ID == "" {
		return errors.New("a Legal Hold reminder requires an Export ID")
	}
	if export.Hold.NextReviewAt == nil {
		return errors.New("a Legal Hold reminder requires a review instant")
	}
	notificationID, err := idgen.UUID()
	if err != nil {
		return fmt.Errorf("generate Legal Hold reminder id: %w", err)
	}
	selected := catalogFor(s.locale)
	holder := ""
	if export.Hold.HeldBy != nil {
		holder = sanitizeIdentifier(export.Hold.HeldBy.ID)
	}
	params := map[string]string{
		"export": sanitizeIdentifier(export.ID),
		"due":    export.Hold.NextReviewAt.UTC().Format(time.RFC3339),
		"holder": holder,
	}
	title := truncateUTF8(selected.text(msgTitleLegalHoldReview, params),
		domain.MaxNotificationTitleLength)
	message := truncateUTF8(selected.text(msgBodyLegalHoldReview, params),
		domain.MaxNotificationMessageLength)
	delivery := s.sender.Send(ctx, OutboundMessage{
		NotificationID: notificationID,
		Title:          title,
		Message:        message,
		Severity:       contract.SeverityWarning,
	})
	switch delivery.Outcome {
	case domain.NotificationAttemptDelivered, domain.NotificationAttemptDuplicate:
		return nil
	case domain.NotificationAttemptRetryableFailure:
		return fmt.Errorf("legal hold review reminder is retryable: %s",
			sanitizeErrorCode(delivery.ErrorCode))
	case domain.NotificationAttemptPermanentFailure:
		return fmt.Errorf("legal hold review reminder was rejected: %s",
			sanitizeErrorCode(delivery.ErrorCode))
	default:
		return errors.New("legal hold review reminder returned an undeclared delivery outcome")
	}
}

// sanitizeErrorCode keeps a stable adapter code without leaking an error body.
func sanitizeErrorCode(code string) string {
	if code == "" {
		return "notifier_unavailable"
	}
	if len(code) > domain.MaxNotificationErrorCodeLength {
		return code[:domain.MaxNotificationErrorCodeLength]
	}
	return code
}
