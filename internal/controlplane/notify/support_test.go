package notify_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlnotify "github.com/sagehou/FleetOps/internal/controlplane/notify"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Fixture identities are stable strings, never secrets. They make a failure readable.
const (
	testNodeID  = domain.NodeID("82222222-2222-2222-2222-222222222222")
	testAgentID = domain.AgentIdentityID("83333333-3333-3333-3333-333333333333")
	testUserID  = domain.UserID("81111111-1111-1111-1111-111111111111")
)

// testInstant is the fixed epoch every fixture uses.
func testInstant() time.Time {
	return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
}

// fixture is one migrated Control Plane store with an active Agent and its notification service.
type fixture struct {
	store   *sqlitestore.Store
	service *controlnotify.Service
	sender  *scriptedSender
	nodeID  domain.NodeID
	agentID domain.AgentIdentityID
}

// openStoreAt opens and migrates a store at path. The caller owns path and may reopen it after
// Close to prove durability.
func openStoreAt(t *testing.T, path string) *sqlitestore.Store {
	t.Helper()
	store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path:             path,
		BackupDirectory:  filepath.Join(t.TempDir(), "backups"),
		RestoreWorkspace: filepath.Join(t.TempDir(), "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	return store
}

// openTestStore opens a store in its own temporary directory.
func openTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	return openStoreAt(t, filepath.Join(t.TempDir(), "data", "controlplane.sqlite"))
}

// seedTestAgent creates the user, node and active Agent identity the event fixture needs.
func seedTestAgent(t *testing.T, store *sqlitestore.Store) {
	t.Helper()
	ctx := context.Background()
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID:       testUserID,
		Username: "notify-owner",
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(testNodeID, "notify-host", testInstant())
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(testAgentID, testNodeID, "fingerprint-notify",
		contract.AgentKeyAlgorithmMLDsaX65, testInstant())
	if err != nil {
		t.Fatalf("construct agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", testInstant()); err != nil {
		t.Fatalf("activate agent identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent identity: %v", err)
	}
}

// newTestService builds a notification service with test-sized bounds.
func newTestService(t *testing.T, store *sqlitestore.Store, sender controlnotify.Sender,
	configure func(*controlnotify.Config)) *controlnotify.Service {
	t.Helper()
	config := controlnotify.Config{
		Repository: store.Notifications(),
		Sender:     sender,
		Locale:     "en-US",
		Retry:      domain.NotificationRetryPolicy{MaxAttempts: 3},
		Queue: domain.NotificationQueuePolicy{
			MaxPending:          10,
			PendingTTL:          3600,
			MaxIntakePerRun:     50,
			MaxDeliveriesPerRun: 10,
			EventLookback:       86400,
			SeenRetention:       604800,
		},
	}
	if configure != nil {
		configure(&config)
	}
	service, err := controlnotify.New(config)
	if err != nil {
		t.Fatalf("build notification service: %v", err)
	}
	return service
}

// newFixture builds a store, an active Agent and a notification service with test-sized bounds.
func newFixture(t *testing.T, sender *scriptedSender, configure func(*controlnotify.Config)) *fixture {
	t.Helper()
	store := openTestStore(t)
	seedTestAgent(t, store)
	return &fixture{
		store:   store,
		service: newTestService(t, store, sender, configure),
		sender:  sender,
		nodeID:  testNodeID,
		agentID: testAgentID,
	}
}

// insertEvent commits one event through the real telemetry repository.
func (f *fixture) insertEvent(t *testing.T, eventID string, eventType contract.EventType,
	severity contract.Severity, occurredAt time.Time, resourceID *domain.ResourceID) {
	t.Helper()
	insertEventInto(t, f.store, f.nodeID, f.agentID, eventID, eventType, severity, occurredAt, resourceID)
}

// insertEventInto commits one event through the real telemetry repository.
func insertEventInto(t *testing.T, store *sqlitestore.Store, nodeID domain.NodeID,
	agentID domain.AgentIdentityID, eventID string, eventType contract.EventType,
	severity contract.Severity, occurredAt time.Time, resourceID *domain.ResourceID) {
	t.Helper()
	owner := nodeID
	event := domain.Event{
		ID:         eventID,
		Type:       eventType,
		Severity:   severity,
		OccurredAt: occurredAt,
		NodeID:     &owner,
		ResourceID: resourceID,
		Source:     "test.notify",
		// The payload deliberately carries values a notification must never reproduce.
		Payload: map[string]any{
			"reason":   "fixture",
			"secret":   "token=super-secret-notify-value",
			"hostname": "untrusted\nhost.example",
		},
	}
	report := domain.EventReport{
		BatchID: "batch-" + eventID,
		NodeID:  nodeID,
		AgentID: agentID,
		Events:  []domain.Event{event},
	}
	if _, err := store.Telemetry().ApplyEventReport(context.Background(), report, occurredAt); err != nil {
		t.Fatalf("insert event %s: %v", eventID, err)
	}
}

// mustProcess runs one pipeline pass and fails the test on a storage error.
func mustProcess(t *testing.T, service *controlnotify.Service, now time.Time) domain.NotificationProcessResult {
	t.Helper()
	result, err := service.Process(context.Background(), now)
	if err != nil {
		t.Fatalf("process notifications: %v", err)
	}
	return result
}

// listNotifications returns every stored notification matching filter, unpaged.
func listNotifications(t *testing.T, store *sqlitestore.Store, filter domain.NotificationFilter) []domain.Notification {
	t.Helper()
	page, err := store.Notifications().ListNotifications(context.Background(), filter, persistence.Page{Limit: 200})
	if err != nil {
		t.Fatalf("list notifications: %v", err)
	}
	return page.Items
}

// operatorActor is an instance-scoped human, the only caller allowed to read delivery state.
func operatorActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "operator-1"},
		Role:      domain.RoleOperator,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeInstance}},
	}
}

// agentActor is an Agent principal, which must never read the notification queue.
func agentActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: testAgentID},
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
	}
}

// scriptedSender records every message and answers from a script, falling back to delivered.
type scriptedSender struct {
	mu       sync.Mutex
	messages []controlnotify.OutboundMessage
	fallback controlnotify.Delivery
}

// Send implements notify.Sender.
func (s *scriptedSender) Send(_ context.Context, message controlnotify.OutboundMessage) controlnotify.Delivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messages = append(s.messages, message)
	return s.fallback
}

// setFallback replaces the result used for subsequent sends.
func (s *scriptedSender) setFallback(result controlnotify.Delivery) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fallback = result
}

// sent returns the recorded messages.
func (s *scriptedSender) sent() []controlnotify.OutboundMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]controlnotify.OutboundMessage(nil), s.messages...)
}

// delivered is a successful adapter result.
func delivered() controlnotify.Delivery {
	return controlnotify.Delivery{Outcome: domain.NotificationAttemptDelivered, StatusCode: 200}
}

// retryableFailure is a transient adapter result.
func retryableFailure() controlnotify.Delivery {
	return controlnotify.Delivery{
		Outcome:    domain.NotificationAttemptRetryableFailure,
		StatusCode: 503,
		ErrorCode:  "server_error",
		Latency:    time.Millisecond,
		Err:        errors.New("simulated notifier outage"),
	}
}

// permanentFailure is a configuration failure a retry cannot fix.
func permanentFailure() controlnotify.Delivery {
	return controlnotify.Delivery{
		Outcome:    domain.NotificationAttemptPermanentFailure,
		StatusCode: 401,
		ErrorCode:  "unauthorized",
		Latency:    time.Millisecond,
	}
}
