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

// NotifyExportPreauthorizationExpiry sends one pre-expiry reminder to the Owner/Admin channel.
//
// The preauthorization is instance-scoped (an Agent grant has no node), so this method reuses the
// #15 pipeline's reviewed catalogs, locale resolution and sender adapter without inventing a fake
// node. The reminder is advisory: it carries only the preauthorization, Agent and owning-user
// identifiers plus the expiry instant, never package content or a free-form note.
//
// The caller records the one-shot marker only after this returns nil. A retryable or permanent
// sender result is returned as an error so the next sweep retries a temporary notifier outage
// instead of silently losing the reminder.
func (s *Service) NotifyExportPreauthorizationExpiry(ctx context.Context,
	grant domain.ExportPreauthorization) error {
	if grant.ID == "" {
		return errors.New("an export preauthorization reminder requires a grant id")
	}
	if grant.ExpiresAt.IsZero() {
		return errors.New("an export preauthorization reminder requires an expiry instant")
	}
	notificationID, err := idgen.UUID()
	if err != nil {
		return fmt.Errorf("generate export preauthorization reminder id: %w", err)
	}
	owner := ""
	if grant.OwningUserID != nil {
		owner = string(*grant.OwningUserID)
	}
	params := map[string]string{
		"preauthorization": sanitizeIdentifier(grant.ID),
		"agent":            sanitizeIdentifier(grant.GranteeID),
		"owner":            sanitizeIdentifier(owner),
		"due":              grant.ExpiresAt.UTC().Format(time.RFC3339),
	}
	selected := catalogFor(s.locale)
	title := truncateUTF8(selected.text(msgTitleExportPreauthExpiry, params),
		domain.MaxNotificationTitleLength)
	message := truncateUTF8(selected.text(msgBodyExportPreauthExpiry, params),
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
		return fmt.Errorf("export preauthorization expiry reminder is retryable: %s",
			sanitizeErrorCode(delivery.ErrorCode))
	case domain.NotificationAttemptPermanentFailure:
		return fmt.Errorf("export preauthorization expiry reminder was rejected: %s",
			sanitizeErrorCode(delivery.ErrorCode))
	default:
		return errors.New("export preauthorization expiry reminder returned an undeclared delivery outcome")
	}
}
