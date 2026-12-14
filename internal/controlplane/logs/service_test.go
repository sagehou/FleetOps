package logs

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	testUserID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	testOwner   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	testAgentID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	testNodeIDA = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	testNodeIDB = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

// recordingAudit captures the audit events the service writes.
type recordingAudit struct {
	mu     sync.Mutex
	events []domain.AuditEvent
	err    error
}

func (r *recordingAudit) Record(_ context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return domain.AuditEvent{}, r.err
	}
	r.events = append(r.events, event)
	return event, nil
}

func (r *recordingAudit) actions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	actions := make([]string, 0, len(r.events))
	for _, event := range r.events {
		actions = append(actions, event.Action)
	}
	return actions
}

// manualClock advances deterministically so the lease test does not sleep.
type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

// TestQueryReturnsABoundedRedactedExcerpt proves the happy path is actually bounded, redacted
// and audited, not merely accepted.
func TestQueryReturnsABoundedRedactedExcerpt(t *testing.T) {
	t.Parallel()
	service, nodeID, human, agent, audit := newTestService(t, nil)
	secret := "tok" + "en_live_" + "0123456789abcdef"

	resultCh, errCh := startQuery(t, service, human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  10,
	})
	request := waitForRequest(t, service)
	if request.Target != "nginx" || request.Source != contract.LogSourceKindDocker {
		t.Fatalf("request = %+v, want the docker target", request)
	}
	ack, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 1,
		Lines: []domain.LogLine{
			{Stream: contract.LogStreamNameStdout, Message: "started token=" + secret},
			{Stream: contract.LogStreamNameStdout, Message: "listening on :8080"},
		},
		Done: true,
	})
	if err != nil {
		t.Fatalf("submit chunk: %v", err)
	}
	if !ack.Accepted || !ack.Canceled {
		t.Errorf("ack = %+v, want accepted and canceled", ack)
	}
	result := awaitResult(t, resultCh, errCh)
	if len(result.Lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(result.Lines))
	}
	if contains(result.Lines[0].Message, secret) {
		t.Errorf("secret survived redaction: %q", result.Lines[0].Message)
	}
	if !contains(result.Lines[0].Message, redactlogPlaceholder) {
		t.Errorf("no redaction placeholder in %q", result.Lines[0].Message)
	}
	if result.Bytes == 0 || result.StartedAt.IsZero() || result.EndedAt.IsZero() {
		t.Errorf("result lacks byte or time accounting: %+v", result)
	}
	actions := audit.actions()
	if !containsString(actions, actionLogQuery) {
		t.Errorf("audit actions = %v, want %s", actions, actionLogQuery)
	}
}

// TestQueryRejectsANodeOutsideTheCallersScope proves scope is a service decision and the
// returned code is the documented forbidden code.
func TestQueryRejectsANodeOutsideTheCallersScope(t *testing.T) {
	t.Parallel()
	service, nodeID, human, _, _ := newTestService(t, nil)
	human.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeIDB}}
	_, err := service.Query(context.Background(), human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  10,
	})
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("error = %v, want permission_denied", err)
	}
}

// TestQueryRefusesARequestAboveTheCeiling proves over-limit requests return a contract error
// instead of being silently clamped.
func TestQueryRefusesARequestAboveTheCeiling(t *testing.T) {
	t.Parallel()
	service, nodeID, human, _, _ := newTestService(t, nil)
	_, err := service.Query(context.Background(), human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  domain.MaxLogLines + 1,
	})
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeValidationFailed {
		t.Fatalf("error = %v, want validation_failed", err)
	}
}

// TestQueryTimesOutWithoutAnAgent proves a missing Agent releases the request and returns the
// stable dependency-unavailable code.
func TestQueryTimesOutWithoutAnAgent(t *testing.T) {
	t.Parallel()
	service, nodeID, human, _, audit := newTestService(t, func(config *Config) {
		config.QueryTimeout = 50 * time.Millisecond
	})
	_, err := service.Query(context.Background(), human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  10,
	})
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeDependencyUnavailable {
		t.Fatalf("error = %v, want dependency_unavailable", err)
	}
	if service.relay.requestCount() != 0 {
		t.Errorf("request registry = %d, want 0 after the timeout", service.relay.requestCount())
	}
	if !containsString(audit.actions(), actionLogQuery) {
		t.Errorf("audit actions = %v, want a failed query event", audit.actions())
	}
}

// TestAuditFailureFailsAQueryClosed proves a read that cannot be audited is not returned.
func TestAuditFailureFailsAQueryClosed(t *testing.T) {
	t.Parallel()
	service, nodeID, human, agent, audit := newTestService(t, nil)
	audit.err = errors.New("audit unavailable")
	resultCh, errCh := startQuery(t, service, human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  10,
	})
	request := waitForRequest(t, service)
	if _, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 1,
		Lines:    []domain.LogLine{{Stream: contract.LogStreamNameStdout, Message: "ready"}},
		Done:     true,
	}); err != nil {
		t.Fatalf("submit chunk: %v", err)
	}
	select {
	case result := <-resultCh:
		t.Fatalf("query returned %+v despite an audit failure", result)
	case err := <-errCh:
		if err == nil {
			t.Fatal("query returned no error despite an audit failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("query did not settle")
	}
}

// TestStreamLimitReturnsRateLimitedAndCloseReleases proves the per-principal stream ceiling is
// enforced and a disconnect frees the slot immediately.
func TestStreamLimitReturnsRateLimitedAndCloseReleases(t *testing.T) {
	t.Parallel()
	service, nodeID, human, _, _ := newTestService(t, nil)
	input := app.LogQueryInput{Source: contract.LogSourceKindDocker, Target: "nginx", Lines: 10}
	first, err := service.Stream(context.Background(), human, nodeID, input)
	if err != nil {
		t.Fatalf("first stream: %v", err)
	}
	defer first.Close()
	second, err := service.Stream(context.Background(), human, nodeID, input)
	if err != nil {
		t.Fatalf("second stream: %v", err)
	}
	defer second.Close()
	if _, err := service.Stream(context.Background(), human, nodeID, input); err == nil {
		t.Fatal("third stream was accepted over the documented ceiling")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Code != app.AuthCodeRateLimited {
		t.Fatalf("third stream error = %v, want rate_limited", err)
	}
	first.Close()
	third, err := service.Stream(context.Background(), human, nodeID, input)
	if err != nil {
		t.Fatalf("stream after close: %v", err)
	}
	third.Close()
}

// TestClaimRefusesAnAgentWithoutTheLogCapability proves a queued request is canceled rather
// than handed to an Agent that was never granted the capability.
func TestClaimRefusesAnAgentWithoutTheLogCapability(t *testing.T) {
	t.Parallel()
	service, nodeID, _, agent, _ := newTestService(t, nil)
	now := time.Now().UTC()
	if _, err := service.relay.create(testUserID, testAgentID, nodeID, contract.LogSourceKindDocker,
		"nginx", 10, 4096, now, now, false, now); err != nil {
		t.Fatalf("create request: %v", err)
	}
	noCapability := agent
	noCapability.Capabilities = nil
	if _, err := service.ClaimLogRequest(context.Background(), noCapability); err == nil {
		t.Fatal("an Agent without log_query claimed a request")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("claim error = %v, want permission_denied", err)
	}
	if service.relay.requestCount() != 0 {
		t.Errorf("request registry = %d, want the refused request canceled", service.relay.requestCount())
	}
}

// TestSourceRegistrationIsIdempotentAndResolvesThePath proves a file query is addressed by a
// registration and the Agent receives the registered relative path.
func TestSourceRegistrationIsIdempotentAndResolvesThePath(t *testing.T) {
	t.Parallel()
	service, nodeID, human, agent, audit := newTestService(t, nil)
	input := app.LogSourceCreateInput{
		Kind:           contract.LogSourceKindFile,
		Target:         "nginx/access.log",
		DisplayName:    "nginx access",
		IdempotencyKey: "register-nginx-access",
	}
	created, err := service.CreateSource(context.Background(), human, nodeID, input)
	if err != nil {
		t.Fatalf("create source: %v", err)
	}
	if created.Replayed {
		t.Error("first registration was reported as a replay")
	}
	replayed, err := service.CreateSource(context.Background(), human, nodeID, input)
	if err != nil {
		t.Fatalf("replay source: %v", err)
	}
	if !replayed.Replayed || replayed.Value.ID != created.Value.ID {
		t.Errorf("replay = %+v, want the existing source", replayed)
	}

	resultCh, errCh := startQuery(t, service, human, nodeID, app.LogQueryInput{
		Source:   contract.LogSourceKindFile,
		SourceID: created.Value.ID,
		Lines:    10,
	})
	request := waitForRequest(t, service)
	if request.Target != "nginx/access.log" {
		t.Errorf("Agent target = %q, want the registered relative path", request.Target)
	}
	if _, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 1,
		Lines:    []domain.LogLine{{Stream: contract.LogStreamNameFile, Message: "line"}},
		Done:     true,
	}); err != nil {
		t.Fatalf("submit chunk: %v", err)
	}
	result := awaitResult(t, resultCh, errCh)
	if len(result.Lines) != 1 || result.Lines[0].Stream != contract.LogStreamNameFile {
		t.Errorf("result = %+v, want one file line", result)
	}
	if !containsString(audit.actions(), actionLogSourceCreate) {
		t.Errorf("audit actions = %v, want %s", audit.actions(), actionLogSourceCreate)
	}
}

// TestSubmitChunkIsIdempotent proves a retried sequence does not duplicate a line.
func TestSubmitChunkIsIdempotent(t *testing.T) {
	t.Parallel()
	service, nodeID, human, agent, _ := newTestService(t, nil)
	resultCh, errCh := startQuery(t, service, human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  10,
	})
	request := waitForRequest(t, service)
	for _, message := range []string{"first", "duplicate"} {
		if _, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
			Sequence: 1,
			Lines:    []domain.LogLine{{Stream: contract.LogStreamNameStdout, Message: message}},
		}); err != nil {
			t.Fatalf("submit sequence 1 (%s): %v", message, err)
		}
	}
	if _, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 2,
		Done:     true,
	}); err != nil {
		t.Fatalf("complete: %v", err)
	}
	result := awaitResult(t, resultCh, errCh)
	if len(result.Lines) != 1 || result.Lines[0].Message != "first" {
		t.Errorf("result lines = %+v, want the first line once", result.Lines)
	}
}

// TestStreamLeaseIsRenewedByAnEmptyChunk proves a quiet followed stream survives past the
// initial lease and that a line after the renewal is still accepted.
func TestStreamLeaseIsRenewedByAnEmptyChunk(t *testing.T) {
	t.Parallel()
	clock := &manualClock{now: time.Now().UTC()}
	service, nodeID, human, agent, _ := newTestService(t, func(config *Config) {
		config.Lease = time.Second
		config.Clock = clock
	})
	stream, err := service.Stream(context.Background(), human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
		Lines:  10,
	})
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	defer stream.Close()
	request := waitForRequest(t, service)
	clock.Advance(500 * time.Millisecond)
	if ack, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 1,
	}); err != nil || !ack.Accepted || ack.Canceled {
		t.Fatalf("empty keepalive chunk = %+v, %v", ack, err)
	}
	// Without the renewal the original lease ended at +1s; the line at +1.2s succeeds only
	// because the empty chunk moved the lease to +1.5s.
	clock.Advance(700 * time.Millisecond)
	if ack, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 2,
		Lines:    []domain.LogLine{{Stream: contract.LogStreamNameStdout, Message: "after the lease"}},
		Done:     true,
	}); err != nil || !ack.Accepted {
		t.Fatalf("line after renewal = %+v, %v", ack, err)
	}
	select {
	case line := <-stream.Lines():
		if line.Message != "after the lease" {
			t.Errorf("line = %q, want the renewed stream line", line.Message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stream did not deliver the line")
	}
}

// TestTruncatedPrivateKeyIsErasedFromDeliveredLogs proves the log path erases a key paste that has
// no footer. The shared scrubber's pattern catalogue can only match a complete BEGIN/END pair, so
// this is the shape that used to survive: a header and its body with the paste cut off, which the
// Agent-side and Control Plane log scrubbing both go through.
func TestTruncatedPrivateKeyIsErasedFromDeliveredLogs(t *testing.T) {
	t.Parallel()
	service, nodeID, human, agent, _ := newTestService(t, nil)
	// The body is assembled at runtime: a committed private-key shape is exactly what secret
	// scanning exists to catch, and the test must not have to silence that check.
	keyBody := "MIIEow" + "IBAAKCAQEA" + "truncatedkeymaterial0123456789"
	line := "deploy: pasting key -> " + "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" +
		keyBody + "\n" + "and the operator never pasted the END line"

	resultCh, errCh := startQuery(t, service, human, nodeID, app.LogQueryInput{
		Source: contract.LogSourceKindDocker,
		Target: "deploy",
		Lines:  5,
	})
	request := waitForRequest(t, service)
	if _, err := service.SubmitLogChunk(context.Background(), agent, request.ID, app.LogChunkInput{
		Sequence: 1,
		Lines: []domain.LogLine{
			{Stream: contract.LogStreamNameStdout, Message: line},
		},
		Done: true,
	}); err != nil {
		t.Fatalf("submit chunk: %v", err)
	}
	result := awaitResult(t, resultCh, errCh)
	if len(result.Lines) != 1 {
		t.Fatalf("lines = %d, want 1", len(result.Lines))
	}
	delivered := result.Lines[0].Message
	if contains(delivered, keyBody) {
		t.Fatalf("truncated key material survived to the API response: %q", delivered)
	}
	if contains(delivered, "OPENSSH PRIVATE KEY") {
		t.Fatalf("the private-key header survived: %q", delivered)
	}
	if !contains(delivered, redactlogPlaceholder) {
		t.Fatalf("no redaction placeholder in %q", delivered)
	}
	// Ordinary text before the block is preserved, so redaction cannot be confused with data loss.
	if !contains(delivered, "deploy: pasting key ->") {
		t.Fatalf("the text before the key block was destroyed: %q", delivered)
	}
}

// redactlogPlaceholder is the shared redaction marker.
const redactlogPlaceholder = "[REDACTED]"

// newTestService builds an isolated store, a node, an active Agent and a service.
func newTestService(t *testing.T, mutate func(*Config)) (*Service, domain.NodeID, app.Actor, app.Actor, *recordingAudit) {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Now().UTC()
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: testUserID, Username: "owner", DisplayName: "Owner", Status: persistence.UserStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(testNodeIDA, "node-a", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	agent, err := domain.NewAgentIdentity(testAgentID, node.ID, "fixture-fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	agent.Capabilities = []domain.AgentCapability{
		{Kind: contract.AgentCapabilityKindLogQuery},
		{Kind: contract.AgentCapabilityKindLogStream},
	}
	if err := agent.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *agent, testUserID); err != nil {
		t.Fatalf("create agent: %v", err)
	}

	nodeScope := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: node.ID}
	human := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID, DisplayName: "owner"},
		Role:      domain.RoleOwner,
		Permissions: []domain.Permission{
			domain.PermissionLogsRead,
			domain.PermissionNodesWrite,
		},
		Scopes:    []domain.ResourceScope{nodeScope},
		Transport: domain.TransportREST,
	}
	owner := domain.UserID(testUserID)
	agentActor := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: agent.ID, DisplayName: "agent"},
		Permissions:    []domain.Permission{domain.PermissionLogsRead},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindLogQuery, contract.AgentCapabilityKindLogStream},
		GrantsResolved: true,
		OwningUserID:   &owner,
		Scopes:         []domain.ResourceScope{nodeScope},
		Transport:      domain.TransportAgent,
	}

	audit := &recordingAudit{}
	config := Config{
		Store:  store,
		Audit:  audit,
		Logger: slog.New(slog.DiscardHandler),
	}
	if mutate != nil {
		mutate(&config)
	}
	service, err := New(config)
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	t.Cleanup(service.Close)
	return service, node.ID, human, agentActor, audit
}

// startQuery runs a query in the background and returns its result channels.
func startQuery(t *testing.T, service *Service, actor app.Actor, nodeID domain.NodeID,
	input app.LogQueryInput) (<-chan domain.LogResult, <-chan error) {
	t.Helper()
	resultCh := make(chan domain.LogResult, 1)
	errCh := make(chan error, 1)
	go func() {
		result, err := service.Query(context.Background(), actor, nodeID, input)
		if err != nil {
			errCh <- err
			return
		}
		resultCh <- result
	}()
	return resultCh, errCh
}

// waitForRequest waits until the service has registered one request.
func waitForRequest(t *testing.T, service *Service) *domain.LogRequest {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if service.relay.requestCount() > 0 {
			// Claim with the fixture Agent so the test can submit chunks. The caller's test
			// uses the same active identity.
			request, err := service.ClaimLogRequest(context.Background(), testAgentActor(t))
			if err != nil {
				t.Fatalf("claim: %v", err)
			}
			if request != nil {
				return request
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("no log request was registered")
	return nil
}

// testAgentActor builds the fixture Agent actor for a claim. It is a separate helper so the
// test's human/agent distinction stays visible at each call site.
func testAgentActor(t *testing.T) app.Actor {
	t.Helper()
	return app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: testAgentID, DisplayName: "agent"},
		Permissions:    []domain.Permission{domain.PermissionLogsRead},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindLogQuery, contract.AgentCapabilityKindLogStream},
		GrantsResolved: true,
		OwningUserID:   userPointer(),
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeIDA}},
		Transport:      domain.TransportAgent,
	}
}

func userPointer() *domain.UserID {
	value := domain.UserID(testUserID)
	return &value
}

// awaitResult waits for a query result or error.
func awaitResult(t *testing.T, resultCh <-chan domain.LogResult, errCh <-chan error) domain.LogResult {
	t.Helper()
	select {
	case result := <-resultCh:
		return result
	case err := <-errCh:
		t.Fatalf("query failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("query did not settle")
	}
	return domain.LogResult{}
}

func contains(value, substring string) bool {
	return strings.Contains(value, substring)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
