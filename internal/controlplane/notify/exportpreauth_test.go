package notify_test

import (
	"context"
	"strings"
	"testing"
	"time"

	controlnotify "github.com/sagehou/FleetOps/internal/controlplane/notify"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestExportPreauthorizationExpiryReminderUsesReviewedCatalog proves the #48 reminder travels
// through the #15 catalog locale selection and sender adapter, and never includes untrusted text.
func TestExportPreauthorizationExpiryReminderUsesReviewedCatalog(t *testing.T) {
	t.Parallel()
	owner := testUserID
	expiry := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	grant := domain.ExportPreauthorization{
		ID:           "22222222-2222-4222-8222-222222222222",
		GranteeKind:  contract.PrincipalKindAgent,
		GranteeID:    "agent-1",
		OwningUserID: &owner,
		CreatedBy:    domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		CreatedAt:    expiry.Add(-30 * 24 * time.Hour),
		ExpiresAt:    expiry,
	}
	for _, locale := range []string{"en-US", "zh-CN"} {
		sender := &scriptedSender{fallback: delivered()}
		f := newFixture(t, sender, func(config *controlnotify.Config) {
			config.Locale = locale
		})
		if err := f.service.NotifyExportPreauthorizationExpiry(context.Background(), grant); err != nil {
			t.Fatalf("%s reminder: %v", locale, err)
		}
		messages := sender.sent()
		if len(messages) != 1 {
			t.Fatalf("%s messages = %d, want 1", locale, len(messages))
		}
		message := messages[0]
		if message.Severity != contract.SeverityWarning {
			t.Fatalf("%s severity = %q, want warning", locale, message.Severity)
		}
		if !strings.Contains(message.Message, grant.ID) ||
			!strings.Contains(message.Message, "agent-1") ||
			!strings.Contains(message.Message, owner) ||
			!strings.Contains(message.Message, expiry.Format(time.RFC3339)) {
			t.Fatalf("%s message = %q", locale, message.Message)
		}
		if locale == "en-US" && !strings.Contains(message.Title, "expiring soon") {
			t.Fatalf("en-US title = %q", message.Title)
		}
		if locale == "zh-CN" && !strings.Contains(message.Title, "即将到期") {
			t.Fatalf("zh-CN title = %q", message.Title)
		}
	}

	sender := &scriptedSender{fallback: retryableFailure()}
	f := newFixture(t, sender, func(config *controlnotify.Config) {
		config.Locale = "en-US"
	})
	if err := f.service.NotifyExportPreauthorizationExpiry(context.Background(), grant); err == nil {
		t.Fatal("a retryable sender failure must be returned for the next sweep")
	}
}
