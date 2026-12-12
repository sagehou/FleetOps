package notify_test

import (
	"strings"
	"testing"
	"time"

	controlnotify "github.com/sagehou/FleetOps/internal/controlplane/notify"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestNotificationTextIsLocalizedAndRedacted proves notification text is fully localized in both
// shipped locales and that no event payload, hostname or Agent-supplied resource identifier can
// reach the pushed message.
func TestNotificationTextIsLocalizedAndRedacted(t *testing.T) {
	t.Parallel()

	model := controlnotify.RenderModel{
		Kind:       domain.NotificationKindAlert,
		EventType:  contract.EventTypeNodeUnreachable,
		Severity:   contract.SeverityError,
		NodeID:     testNodeID,
		OccurredAt: testInstant(),
		Locale:     "en-US",
	}
	englishTitle, englishMessage := controlnotify.Render(model)
	if englishTitle != "FleetOps alert: Node unreachable" {
		t.Errorf("en-US title = %q, want the alert title with the localized event", englishTitle)
	}
	for _, want := range []string{
		"Severity: Error",
		"Node: " + string(testNodeID),
		"Occurred (UTC): 2026-01-02T12:00:00Z",
	} {
		if !strings.Contains(englishMessage, want) {
			t.Errorf("en-US message = %q, want it to contain %q", englishMessage, want)
		}
	}

	model.Locale = "zh-CN"
	chineseTitle, chineseMessage := controlnotify.Render(model)
	if chineseTitle != "FleetOps 告警：节点离线" {
		t.Errorf("zh-CN title = %q, want the localized alert title", chineseTitle)
	}
	for _, want := range []string{
		"严重级别：错误",
		"节点：" + string(testNodeID),
		"发生时间（UTC）：2026-01-02T12:00:00Z",
	} {
		if !strings.Contains(chineseMessage, want) {
			t.Errorf("zh-CN message = %q, want it to contain %q", chineseMessage, want)
		}
	}

	// An unsupported locale falls back to en-US instead of failing a delivery.
	model.Locale = "de-DE"
	fallbackTitle, _ := controlnotify.Render(model)
	if fallbackTitle != englishTitle {
		t.Errorf("unsupported locale title = %q, want the en-US fallback %q", fallbackTitle, englishTitle)
	}

	// A malicious node identifier cannot forge a second line or inject a label.
	model.NodeID = domain.NodeID("node-1\nSeverity: Critical")
	_, injected := controlnotify.Render(model)
	if strings.Contains(injected, "\nSeverity: Critical") {
		t.Errorf("message = %q, want the injected newline to be neutralized", injected)
	}
	if strings.Contains(injected, "node-1\n") {
		t.Errorf("message = %q, want the node identifier on one line", injected)
	}

	// End to end: the fixture payload carries a secret and an untrusted hostname. Neither may
	// appear in a pushed message, in either locale.
	for _, locale := range []string{"en-US", "zh-CN"} {
		sender := &scriptedSender{fallback: delivered()}
		f := newFixture(t, sender, func(config *controlnotify.Config) {
			config.Locale = locale
		})
		f.insertEvent(t, "event-redaction", contract.EventTypeNodeUnreachable,
			contract.SeverityError, testInstant().Add(time.Minute), nil)
		if result := mustProcess(t, f.service, testInstant().Add(5*time.Minute)); result.Delivered != 1 {
			t.Fatalf("%s pass = %+v, want one delivery", locale, result)
		}
		messages := sender.sent()
		if len(messages) != 1 {
			t.Fatalf("%s sender messages = %d, want 1", locale, len(messages))
		}
		for _, forbidden := range []string{
			"super-secret-notify-value", "token=", "untrusted", "reason=", "host.example",
		} {
			if strings.Contains(messages[0].Message, forbidden) {
				t.Errorf("%s message = %q, want it not to contain %q", locale, messages[0].Message, forbidden)
			}
			if strings.Contains(messages[0].Title, forbidden) {
				t.Errorf("%s title = %q, want it not to contain %q", locale, messages[0].Title, forbidden)
			}
		}
	}
}

// TestNotificationRoutesCoverDeclaredEventTypes proves the routing table only uses declared
// contract event types, keys recoveries to a real alert type, and has a label in every locale.
func TestNotificationRoutesCoverDeclaredEventTypes(t *testing.T) {
	t.Parallel()

	routes := domain.DefaultNotificationRoutes()
	if len(routes) == 0 {
		t.Fatal("the notification route table is empty")
	}
	seen := make(map[domain.EventType]bool, len(routes))
	alertTypes := make(map[domain.EventType]bool, len(routes))
	for _, route := range routes {
		if route.Kind == domain.NotificationKindAlert {
			alertTypes[route.EventType] = true
		}
	}
	for _, route := range routes {
		if seen[route.EventType] {
			t.Errorf("event type %q appears twice in the routing table", route.EventType)
		}
		seen[route.EventType] = true

		if _, err := contract.ParseEventType(string(route.EventType)); err != nil {
			t.Errorf("route event type: %v", err)
		}
		if _, err := contract.ParseEventType(string(route.AlertType)); err != nil {
			t.Errorf("route alert type: %v", err)
		}
		switch route.Kind {
		case domain.NotificationKindAlert:
			if route.AlertType != route.EventType {
				t.Errorf("alert %q uses episode type %q, want itself", route.EventType, route.AlertType)
			}
		case domain.NotificationKindRecovery:
			if !alertTypes[route.AlertType] {
				t.Errorf("recovery %q closes %q, which is not an alert route", route.EventType, route.AlertType)
			}
		default:
			t.Errorf("route %q has undeclared kind %q", route.EventType, route.Kind)
		}

		for _, locale := range domain.SupportedLocales {
			title, message := controlnotify.Render(controlnotify.RenderModel{
				Kind:       route.Kind,
				EventType:  route.EventType,
				Severity:   route.MinSeverity,
				NodeID:     testNodeID,
				OccurredAt: testInstant(),
				Locale:     locale,
			})
			if strings.Contains(title, string(route.EventType)) {
				t.Errorf("event %q has no %s label: title fell back to the machine type %q",
					route.EventType, locale, title)
			}
			if title == "" || message == "" {
				t.Errorf("event %q rendered empty text in %s", route.EventType, locale)
			}
		}
	}

	for _, route := range []domain.NotificationRoute{
		{Kind: domain.NotificationKindAlert, MinSeverity: contract.SeverityError},
	} {
		if route.Admit(contract.SeverityWarning) {
			t.Error("a warning cleared an error floor, want it suppressed")
		}
		if !route.Admit(contract.SeverityError) || !route.Admit(contract.SeverityCritical) {
			t.Error("error and critical severities must clear an error floor")
		}
	}
	recovery := domain.NotificationRoute{Kind: domain.NotificationKindRecovery, MinSeverity: contract.SeverityError}
	if !recovery.Admit(contract.SeverityInfo) {
		t.Error("a recovery must not be filtered by severity: the active episode is the authority")
	}
}

// TestNotificationRetryDelayIsExponentialAndCapped proves the retry schedule is bounded,
// deterministic and cannot overflow into an unbounded wait.
func TestNotificationRetryDelayIsExponentialAndCapped(t *testing.T) {
	t.Parallel()

	policy := domain.NotificationRetryPolicy{MaxAttempts: 5, BaseDelay: 2, MaxDelay: 10}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second}
	for index, expected := range want {
		if got := policy.Delay(index + 1); got != expected {
			t.Errorf("Delay(%d) = %s, want %s", index+1, got, expected)
		}
	}
	// A very high attempt number must still cap, not overflow.
	if got := policy.Delay(1000); got != 10*time.Second {
		t.Errorf("Delay(1000) = %s, want the 10s cap", got)
	}
	if got := (domain.NotificationRetryPolicy{}).Delay(3); got != 0 {
		t.Errorf("zero policy Delay(3) = %s, want immediate retry", got)
	}
}

// TestNotificationDedupKeySeparatesEpisodes proves the canonical key cannot collide when an
// identifier contains the visible delimiter.
func TestNotificationDedupKeySeparatesEpisodes(t *testing.T) {
	t.Parallel()

	first := domain.NotificationDedupKey("node-1", contract.EventTypeNodeUnreachable, "disk:/")
	second := domain.NotificationDedupKey("node-1", contract.EventTypeNodeUnreachable, "disk:/var")
	third := domain.NotificationDedupKey("node-1", contract.EventTypeTaskFailed, "disk:/")
	if first == second || first == third || second == third {
		t.Errorf("episode keys collide: %q %q %q", first, second, third)
	}
	if domain.MaxSeverity(contract.SeverityWarning, contract.SeverityCritical) != contract.SeverityCritical {
		t.Error("MaxSeverity did not keep the higher severity")
	}
}
