package healthchecks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/controlplane/healthchecks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestHealthchecksCreateCheckCreatesAndBindsWithoutUpdatingExistingChecks proves the two creation
// paths: a managed check is created exactly once, and binding an existing check reads it without
// ever rewriting its name, period, grace window or history.
func TestHealthchecksCreateCheckCreatesAndBindsWithoutUpdatingExistingChecks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)

	managed := f.createManaged(t, testNodeID, "systemd.restart")
	if managed.Mode != domain.HealthcheckManaged || managed.State != domain.HealthcheckBindingActive {
		t.Fatalf("managed binding = %s/%s, want managed/active", managed.Mode, managed.State)
	}
	if managed.CheckName != "check-systemd.restart" || managed.PeriodSeconds != 60 || managed.GraceSeconds != 30 {
		t.Fatalf("managed snapshot = %+v, want the created values", managed)
	}
	if len(f.api.createdChecks()) != 1 {
		t.Fatalf("create calls = %d, want 1", len(f.api.createdChecks()))
	}
	if len(f.api.pauseCalls()) != 0 {
		t.Fatalf("create paused %v, want no remote modification", f.api.pauseCalls())
	}

	f.api.seedCheck(domain.HealthcheckCheck{
		UUID: "existing-check", Name: "existing name", Status: "up",
		PeriodSeconds: 300, GraceSeconds: 90,
	})
	linked := f.bindExisting(t, testNodeID, "package.upgrade", "existing-check")
	if linked.Mode != domain.HealthcheckLinked || linked.State != domain.HealthcheckBindingActive {
		t.Fatalf("linked binding = %s/%s, want linked/active", linked.Mode, linked.State)
	}
	if linked.CheckName != "existing name" || linked.PeriodSeconds != 300 || linked.GraceSeconds != 90 {
		t.Fatalf("linked snapshot = %+v, want the observed remote values", linked)
	}
	if len(f.api.createdChecks()) != 1 {
		t.Fatalf("binding an existing check created another check: %d", len(f.api.createdChecks()))
	}
	if len(f.api.pauseCalls()) != 0 {
		t.Fatalf("binding an existing check modified the remote: %v", f.api.pauseCalls())
	}
	observed, err := f.api.GetCheck(context.Background(), "existing-check")
	if err != nil {
		t.Fatalf("read remote check: %v", err)
	}
	if observed.Name != "existing name" || observed.PeriodSeconds != 300 || observed.GraceSeconds != 90 {
		t.Fatalf("remote check was rewritten: %+v", observed)
	}
}

// TestHealthchecksBindExistingCheckRejectsASecondLiveBinding proves one check cannot be shared by
// two live node/task-type bindings and one node/task type cannot point at two checks.
func TestHealthchecksBindExistingCheckRejectsASecondLiveBinding(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.api.seedCheck(domain.HealthcheckCheck{UUID: "existing-check", Name: "existing", Status: "up"})
	f.api.seedCheck(domain.HealthcheckCheck{UUID: "other-check", Name: "other", Status: "up"})

	first := f.bindExisting(t, testNodeID, "systemd.restart", "existing-check")

	if _, err := f.service.BindCheck(context.Background(), operatorActor(), domain.HealthcheckBindInput{
		NodeID: testNode2ID, TaskType: "package.upgrade", CheckUUID: "existing-check",
	}); !errors.Is(err, healthchecks.ErrConflict) {
		t.Fatalf("second live binding of one check = %v, want ErrConflict", err)
	}
	if _, err := f.service.BindCheck(context.Background(), operatorActor(), domain.HealthcheckBindInput{
		NodeID: testNodeID, TaskType: "systemd.restart", CheckUUID: "other-check",
	}); !errors.Is(err, healthchecks.ErrConflict) {
		t.Fatalf("second live binding for one node/task type = %v, want ErrConflict", err)
	}

	if _, err := f.service.Unbind(context.Background(), operatorActor(), first.ID); err != nil {
		t.Fatalf("unbind first binding: %v", err)
	}
	if _, err := f.service.BindCheck(context.Background(), operatorActor(), domain.HealthcheckBindInput{
		NodeID: testNode2ID, TaskType: "package.upgrade", CheckUUID: "existing-check",
	}); err != nil {
		t.Fatalf("rebind after unbind: %v", err)
	}
}

// TestHealthchecksUnbindKeepsTheRemoteCheckAndSurvivesAPauseFailure proves an unbind is local and
// final: the remote check is never deleted, and a failed best-effort pause is stored rather than
// turning the operator's unbind into a failure.
func TestHealthchecksUnbindKeepsTheRemoteCheckAndSurvivesAPauseFailure(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	f.service.TaskTransitioned(context.Background(), domain.TaskTransition{
		TaskID: "task-unbind", TaskType: "systemd.restart", Status: contract.TaskStatusRunning,
		Targets:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		OccurredAt: f.clock.Now(),
	})
	if pings := f.pingsFor(t, binding.ID); len(pings) != 1 || pings[0].State != domain.HealthcheckPingPending {
		t.Fatalf("queued pings = %+v, want one pending", pings)
	}

	f.api.setPauseError(&healthchecks.APIError{
		Operation: "pause_check", Code: "server_error", Retryable: true, Err: errors.New("503"),
	})
	updated, err := f.service.Unbind(context.Background(), operatorActor(), binding.ID)
	if err != nil {
		t.Fatalf("unbind must succeed when the remote pause fails: %v", err)
	}
	if updated.State != domain.HealthcheckBindingUnbound {
		t.Fatalf("state = %s, want unbound", updated.State)
	}
	if updated.LastErrorCode != "server_error" {
		t.Fatalf("last error code = %q, want server_error", updated.LastErrorCode)
	}
	if len(f.api.pauseCalls()) != 0 {
		t.Fatalf("a failed pause was recorded as successful: %v", f.api.pauseCalls())
	}
	if _, exists := f.api.checks[binding.CheckUUID]; !exists {
		t.Fatalf("remote check %s disappeared", binding.CheckUUID)
	}
	pings := f.pingsFor(t, binding.ID)
	if len(pings) != 1 || pings[0].State != domain.HealthcheckPingExpired ||
		pings[0].TerminalReason != domain.HealthcheckReasonBindingUnbound {
		t.Fatalf("pending ping after unbind = %+v, want binding_unbound expiry", pings)
	}
	if events := f.auditEvents(t, domain.AuditActionHealthcheckCheckUnbound); len(events) != 1 {
		t.Fatalf("unbind audit events = %d, want 1", len(events))
	}

	// A linked check is unbound without any remote pause at all.
	f.api.seedCheck(domain.HealthcheckCheck{UUID: "linked-check", Name: "linked", Status: "up"})
	linked := f.bindExisting(t, testNode2ID, "package.upgrade", "linked-check")
	before := len(f.api.pauseCalls())
	if _, err := f.service.Unbind(context.Background(), operatorActor(), linked.ID); err != nil {
		t.Fatalf("unbind linked check: %v", err)
	}
	if len(f.api.pauseCalls()) != before {
		t.Fatalf("unbinding a linked check modified the remote")
	}
}

// TestHealthchecksPauseIsConfirmedBeforeTheLocalStateChanges proves pause is remote-first: a
// failure leaves the binding active and the pending work intact, and only a confirmed pause moves
// the local state and expires the queue.
func TestHealthchecksPauseIsConfirmedBeforeTheLocalStateChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	f.service.TaskTransitioned(context.Background(), domain.TaskTransition{
		TaskID: "task-pause", TaskType: "systemd.restart", Status: contract.TaskStatusRunning,
		Targets:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		OccurredAt: f.clock.Now(),
	})

	f.api.setPauseError(&healthchecks.APIError{
		Operation: "pause_check", Code: "network_error", Retryable: true, Err: errors.New("timeout"),
	})
	if _, err := f.service.Pause(context.Background(), operatorActor(), binding.ID); !errors.Is(err, healthchecks.ErrUnavailable) {
		t.Fatalf("pause during an outage = %v, want ErrUnavailable", err)
	}
	if stored := f.storeBinding(t, binding.ID); stored.State != domain.HealthcheckBindingActive {
		t.Fatalf("state after a failed pause = %s, want active", stored.State)
	}
	if len(f.api.pauseCalls()) != 0 {
		t.Fatalf("a failed pause was recorded as successful")
	}
	if pings := f.pingsFor(t, binding.ID); len(pings) != 1 || pings[0].State != domain.HealthcheckPingPending {
		t.Fatalf("pending work was changed by a failed pause: %+v", pings)
	}

	f.api.setPauseError(nil)
	paused, err := f.service.Pause(context.Background(), operatorActor(), binding.ID)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if paused.State != domain.HealthcheckBindingPaused || len(f.api.pauseCalls()) != 1 {
		t.Fatalf("pause = %+v, calls = %v", paused, f.api.pauseCalls())
	}
	pings := f.pingsFor(t, binding.ID)
	if len(pings) != 1 || pings[0].State != domain.HealthcheckPingExpired ||
		pings[0].TerminalReason != domain.HealthcheckReasonBindingPaused {
		t.Fatalf("ping after pause = %+v, want binding_paused expiry", pings)
	}
	if events := f.auditEvents(t, domain.AuditActionHealthcheckCheckPaused); len(events) != 1 {
		t.Fatalf("pause audit events = %d, want 1", len(events))
	}
	// Pausing an already paused binding is idempotent and does not call the remote again.
	if _, err := f.service.Pause(context.Background(), operatorActor(), binding.ID); err != nil {
		t.Fatalf("idempotent pause: %v", err)
	}
	if len(f.api.pauseCalls()) != 1 {
		t.Fatalf("idempotent pause called the remote again: %v", f.api.pauseCalls())
	}
}

// TestHealthchecksDisabledNodePausesManagedAndUnbindsLinkedChecks proves the node-disable rule:
// a managed check is paused and kept, a linked check is unbound locally, and neither is deleted.
func TestHealthchecksDisabledNodePausesManagedAndUnbindsLinkedChecks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	managed := f.createManaged(t, testNode2ID, "package.upgrade")
	f.api.seedCheck(domain.HealthcheckCheck{UUID: "linked-check", Name: "linked", Status: "up"})
	linked := f.bindExisting(t, testNode2ID, "systemd.restart", "linked-check")

	result, err := f.service.Process(context.Background(), f.clock.Now())
	if err != nil {
		t.Fatalf("process: %v", err)
	}
	if result.Paused != 1 || result.Unbound != 1 {
		t.Fatalf("result = %+v, want one pause and one unbind", result)
	}
	if stored := f.storeBinding(t, managed.ID); stored.State != domain.HealthcheckBindingPaused {
		t.Fatalf("managed state = %s, want paused", stored.State)
	}
	if stored := f.storeBinding(t, linked.ID); stored.State != domain.HealthcheckBindingUnbound {
		t.Fatalf("linked state = %s, want unbound", stored.State)
	}
	if len(f.api.pauseCalls()) != 1 || f.api.pauseCalls()[0] != managed.CheckUUID {
		t.Fatalf("pause calls = %v, want only the managed check", f.api.pauseCalls())
	}
	if _, exists := f.api.checks[linked.CheckUUID]; !exists {
		t.Fatalf("linked remote check disappeared; unbind must not delete")
	}
	if events := f.auditEvents(t, domain.AuditActionHealthcheckCheckPaused); len(events) != 1 {
		t.Fatalf("managed pause audit events = %d, want 1", len(events))
	}
	if events := f.auditEvents(t, domain.AuditActionHealthcheckCheckUnbound); len(events) != 1 {
		t.Fatalf("linked unbind audit events = %d, want 1", len(events))
	}
}

// TestHealthchecksBindingChangesAreAudited proves every binding mutation is chained, with stable
// machine detail and no credential.
func TestHealthchecksBindingChangesAreAudited(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	managed := f.createManaged(t, testNodeID, "systemd.restart")
	f.api.seedCheck(domain.HealthcheckCheck{UUID: "existing-check", Name: "existing", Status: "up"})
	linked := f.bindExisting(t, testNodeID, "package.upgrade", "existing-check")
	if _, err := f.service.Pause(context.Background(), operatorActor(), managed.ID); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if _, err := f.service.Unbind(context.Background(), operatorActor(), linked.ID); err != nil {
		t.Fatalf("unbind: %v", err)
	}

	for action, want := range map[string]int{
		domain.AuditActionHealthcheckCheckCreated: 1,
		domain.AuditActionHealthcheckCheckBound:   1,
		domain.AuditActionHealthcheckCheckPaused:  1,
		domain.AuditActionHealthcheckCheckUnbound: 1,
	} {
		events := f.auditEvents(t, action)
		if len(events) != want {
			t.Fatalf("%s audit events = %d, want %d", action, len(events), want)
		}
		for _, event := range events {
			detail, ok := event.Detail["binding_id"].(string)
			if !ok || detail == "" {
				t.Fatalf("%s audit event has no binding id detail", action)
			}
		}
	}
}

// TestHealthchecksAPIKeyNeverReachesStorageLogsOrViews drives the real HTTP adapter with a Secret
// file and proves the key is not in SQLite, a log line, a stored error or a JSON view.
func TestHealthchecksAPIKeyNeverReachesStorageLogsOrViews(t *testing.T) {
	t.Parallel()
	token, tokenFile := tokenFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/checks/" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("X-Api-Key"); got != token {
			t.Errorf("API key header = %q, want the Secret-file token", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"uuid":     "abcdef01-2345-4678-9abc-def012345678",
			"name":     "secret-hygiene-check",
			"ping_url": "https://hc.example/ping/abcdef01-2345-4678-9abc-def012345678",
			"status":   "new",
			"timeout":  60,
			"grace":    30,
		})
	}))
	t.Cleanup(server.Close)
	client, err := healthchecks.NewClient(healthchecks.ClientConfig{
		BaseURL: server.URL, TokenFile: tokenFile, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	f := newFixture(t, func(config *healthchecks.Config) { config.API = client })
	binding, err := f.service.CreateCheck(context.Background(), operatorActor(), domain.HealthcheckCreateInput{
		NodeID: testNodeID, TaskType: "systemd.restart", CheckName: "secret-hygiene-check",
		PeriodSeconds: 60, GraceSeconds: 30,
	})
	if err != nil {
		t.Fatalf("create managed check: %v", err)
	}
	f.service.TaskTransitioned(context.Background(), domain.TaskTransition{
		TaskID: "task-secret", TaskType: "systemd.restart", Status: contract.TaskStatusRunning,
		Targets:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		OccurredAt: f.clock.Now(),
	})

	for _, path := range []string{f.dbPath, f.dbPath + "-wal"} {
		data, readErr := os.ReadFile(path)
		if readErr == nil && bytes.Contains(data, []byte(token)) {
			t.Fatalf("the API key reached %s", path)
		}
	}
	if strings.Contains(f.logs.String(), token) {
		t.Fatalf("the API key reached a log line: %s", f.logs.String())
	}
	for _, view := range []any{binding, f.pingsFor(t, binding.ID), f.auditEvents(t, domain.AuditActionHealthcheckCheckCreated)} {
		encoded, marshalErr := json.Marshal(view)
		if marshalErr != nil {
			t.Fatalf("marshal view: %v", marshalErr)
		}
		if bytes.Contains(encoded, []byte(token)) {
			t.Fatalf("the API key reached a JSON view: %s", encoded)
		}
		if strings.Contains(fmt.Sprintf("%+v", view), token) {
			t.Fatalf("the API key reached a diagnostic dump")
		}
	}
}
