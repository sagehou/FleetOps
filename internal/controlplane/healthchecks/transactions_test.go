package healthchecks_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/healthchecks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

var errAfterAppend = errors.New("injected failure after audit append")

type failingAudit struct {
	healthchecks.AuditRecorder
	failAction string
}

func (a *failingAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	written, err := a.AuditRecorder.RecordTx(ctx, repos, event)
	if err == nil && event.Action == a.failAction {
		return domain.AuditEvent{}, errAfterAppend
	}
	return written, err
}

type transactionFixture struct {
	*fixture
	config healthchecks.Config
	fault  failingAudit
}

func newTransactionFixture(t *testing.T) *transactionFixture {
	t.Helper()
	f := &transactionFixture{}
	f.fixture = newFixture(t, func(config *healthchecks.Config) {
		f.fault.AuditRecorder = config.Audit
		config.Audit = &f.fault
		config.Queue.FailureThreshold = 1
		f.config = *config
	})
	return f
}

func (f *transactionFixture) reopen(t *testing.T) {
	t.Helper()
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := sqlitestore.New(t.Context(), sqlitestore.Config{Path: f.dbPath, BackupDirectory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	f.store = store
	f.audit, err = controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	f.fault.AuditRecorder = f.audit
	f.fault.failAction = ""
	f.config.Store = store
	f.service, err = healthchecks.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *transactionFixture) head(t *testing.T) persistence.AuditHead {
	t.Helper()
	head, err := f.store.Audit().AuditHead(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return head
}

func (f *transactionFixture) verify(t *testing.T, count int) {
	t.Helper()
	report, err := f.audit.VerifyChain(t.Context(), operatorActor(), app.AuditVerificationOptions{})
	if err != nil || report.Status != domain.AuditVerificationVerified || report.CheckedEvents != count || report.Truncated {
		t.Fatalf("audit verification = %+v, err = %v, want %d events", report, err, count)
	}
}

func enqueue(t *testing.T, f *fixture, binding domain.HealthcheckBinding, id string) {
	t.Helper()
	tr := taskTransition(id, contract.TaskStatusRunning, binding.TaskType, f.clock.Now())
	tr.Targets[0].ID = binding.NodeID
	f.service.TaskTransitioned(t.Context(), tr)
}

func TestHealthchecksInsertAuditRollback(t *testing.T) {
	t.Parallel()
	f := newTransactionFixture(t)
	ctx := t.Context()
	before := f.head(t)
	f.fault.failAction = domain.AuditActionHealthcheckCheckCreated
	created, err := f.service.CreateCheck(ctx, operatorActor(), domain.HealthcheckCreateInput{
		NodeID: testNodeID, TaskType: "systemd.restart", CheckName: "managed", PeriodSeconds: 60, GraceSeconds: 30,
	})
	if !errors.Is(err, errAfterAppend) || created.ID != "" {
		t.Fatalf("create returned id %q, error %v", created.ID, err)
	}
	f.api.seedCheck(domain.HealthcheckCheck{UUID: "existing", Name: "existing", Status: "up"})
	f.fault.failAction = domain.AuditActionHealthcheckCheckBound
	linked, err := f.service.BindCheck(ctx, operatorActor(), domain.HealthcheckBindInput{
		NodeID: testNodeID, TaskType: "systemd.restart", CheckUUID: "existing",
	})
	if !errors.Is(err, errAfterAppend) || linked.ID != "" {
		t.Fatalf("bind returned id %q, error %v", linked.ID, err)
	}
	f.reopen(t)
	rows, err := f.service.ListBindings(ctx, operatorActor(), nil)
	if err != nil || len(rows) != 0 || f.head(t) != before {
		t.Fatalf("rollback left %d bindings or changed audit head, err = %v", len(rows), err)
	}
	if calls := f.api.pauseCalls(); len(calls) != 1 || calls[0] != "check-1" {
		t.Fatalf("expected compensation for only the newly created check, got %v", calls)
	}
	f.bindExisting(t, testNodeID, "systemd.restart", "existing")
	f.verify(t, 1)
}

func TestHealthchecksStopAuditRollback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		node      domain.NodeID
		unbind    bool
		automatic bool
	}{
		{"pause", testNodeID, false, false},
		{"unbind", testNodeID, true, false},
		{"disable-managed", testNode2ID, false, true},
		{"disable-linked", testNode2ID, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTransactionFixture(t)
			var binding domain.HealthcheckBinding
			if tc.automatic && tc.unbind {
				f.api.seedCheck(domain.HealthcheckCheck{UUID: "existing", Name: "existing", Status: "up"})
				binding = f.bindExisting(t, tc.node, "systemd.restart", "existing")
			} else {
				binding = f.createManaged(t, tc.node, "systemd.restart")
			}
			enqueue(t, f.fixture, binding, "queued")
			pings := f.pingsFor(t, binding.ID)
			if len(pings) != 1 || pings[0].State != domain.HealthcheckPingPending {
				t.Fatal("missing pending ping")
			}
			before := f.head(t)
			original := f.storeBinding(t, binding.ID)
			action := domain.AuditActionHealthcheckCheckPaused
			target := domain.HealthcheckBindingPaused
			reason := domain.HealthcheckReasonBindingPaused
			if tc.unbind {
				action = domain.AuditActionHealthcheckCheckUnbound
				target = domain.HealthcheckBindingUnbound
				reason = domain.HealthcheckReasonBindingUnbound
			}
			stop := func() error {
				ctx := t.Context()
				if tc.automatic {
					result, err := f.service.Process(ctx, f.clock.Now())
					if err != nil && result.Paused+result.Unbound != 0 {
						t.Fatal("reported a rolled back state transition")
					}
					return err
				}
				op := f.service.Pause
				if tc.unbind {
					op = f.service.Unbind
				}
				row, err := op(ctx, operatorActor(), binding.ID)
				if err != nil && row.ID != "" {
					t.Fatal("returned uncommitted binding")
				}
				return err
			}
			f.clock.Advance(time.Minute)
			f.fault.failAction = action
			if err := stop(); !errors.Is(err, errAfterAppend) {
				t.Fatalf("expected audit failure, got %v", err)
			}
			f.reopen(t)
			if f.head(t) != before || !reflect.DeepEqual(f.storeBinding(t, binding.ID), original) ||
				!reflect.DeepEqual(f.pingsFor(t, binding.ID), pings) {
				t.Fatal("rollback changed binding, queue or audit head")
			}
			for range 2 {
				if err := stop(); err != nil {
					t.Fatal(err)
				}
			}
			stored := f.pingsFor(t, binding.ID)
			if f.storeBinding(t, binding.ID).State != target || len(stored) != 1 ||
				stored[0].State != domain.HealthcheckPingExpired || stored[0].TerminalReason != reason ||
				len(f.auditEvents(t, action)) != 1 || len(f.api.recordedPings()) != 0 {
				t.Fatal("stop did not commit exactly one transition and cancel pending work")
			}
			if tc.automatic && tc.unbind && len(f.api.pauseCalls()) != 0 {
				t.Fatal("automated unbind changed the existing remote check")
			}
			f.verify(t, 2)
		})
	}
}

func TestHealthchecksThresholdAuditRollback(t *testing.T) {
	t.Parallel()
	f := newTransactionFixture(t)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	for i, action := range []string{domain.AuditActionHealthcheckPingFailed, domain.AuditActionHealthcheckPingRecovered} {
		f.clock.Advance(time.Minute)
		f.api.setPingResult(healthchecks.PingResult{Outcome: domain.HealthcheckAttemptPermanentFailure, StatusCode: 400})
		if i == 1 {
			f.api.setPingResult(healthchecks.PingResult{Outcome: domain.HealthcheckAttemptDelivered, StatusCode: 200})
		}
		enqueue(t, f.fixture, binding, action)
		pings := f.pingsFor(t, binding.ID)
		original := f.storeBinding(t, binding.ID)
		before := f.head(t)
		f.fault.failAction = action
		result, err := f.service.Process(t.Context(), f.clock.Now())
		if !errors.Is(err, errAfterAppend) || result.Alerts != 0 || result.PingsAttempted != 0 ||
			strings.Contains(f.logs.String(), action) {
			t.Fatalf("uncommitted alert = %+v, err = %v", result, err)
		}
		f.reopen(t)
		if f.head(t) != before || !reflect.DeepEqual(f.storeBinding(t, binding.ID), original) ||
			!reflect.DeepEqual(f.pingsFor(t, binding.ID), pings) {
			t.Fatal("alert failure changed counter, queue or audit head")
		}
		result, err = f.service.Process(t.Context(), f.clock.Now())
		if err != nil || result.Alerts != 1 || result.PingsAttempted != 1 || len(f.auditEvents(t, action)) != 1 ||
			f.storeBinding(t, binding.ID).ConsecutiveFailures != 1-i {
			t.Fatalf("retry result = %+v, err = %v", result, err)
		}
		f.verify(t, i+2)
	}
	if len(f.api.recordedPings()) != 4 {
		t.Fatal("expected two remote attempts per local commit after injected rollbacks")
	}
	for _, ping := range f.pingsFor(t, binding.ID) {
		if ping.Attempts != 1 || ping.State == domain.HealthcheckPingPending {
			t.Fatalf("incorrect persisted attempt count or state for %s", ping.ID)
		}
	}
}

// delayedAPI holds one worker after the simulated remote operation has completed.
// Another worker must be able to commit locally before the first one returns.
type delayedAPI struct {
	healthchecks.API
	wait func()
}

func (a delayedAPI) PauseCheck(ctx context.Context, uuid string) error {
	err := a.API.PauseCheck(ctx, uuid)
	a.wait()
	return err
}

func (a delayedAPI) Ping(ctx context.Context, url string, kind domain.HealthcheckPingKind) healthchecks.PingResult {
	result := a.API.Ping(ctx, url, kind)
	a.wait()
	return result
}

func (f *transactionFixture) delayedWorker(t *testing.T) (*healthchecks.Service, func(), func()) {
	t.Helper()
	ready, release := make(chan struct{}), make(chan struct{})
	wait := func() {
		close(ready)
		select {
		case <-release:
		case <-t.Context().Done():
		}
	}
	config := f.config
	config.API = delayedAPI{API: f.api, wait: wait}
	config.NewID = func() (string, error) {
		wait()
		return "late-enqueue", nil
	}
	service, err := healthchecks.New(config)
	if err != nil {
		t.Fatal(err)
	}
	return service, func() {
		select {
		case <-ready:
		case <-time.After(15 * time.Second):
			t.Fatal("worker did not reach the expected pause point")
		}
	}, func() { close(release) }
}

func TestHealthchecksLateWorkAfterUnbind(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"pause", "enqueue", "deliver"} {
		t.Run(op, func(t *testing.T) {
			ctx := t.Context()
			f := newTransactionFixture(t)
			binding := f.createManaged(t, testNodeID, "systemd.restart")
			enqueue(t, f.fixture, binding, "original")
			worker, ready, release := f.delayedWorker(t)
			done := make(chan error, 1)
			go func() {
				switch op {
				case "pause":
					_, err := worker.Pause(ctx, operatorActor(), binding.ID)
					done <- err
				case "enqueue":
					worker.TaskTransitioned(ctx, taskTransition("late", contract.TaskStatusRunning, binding.TaskType, testNow))
					done <- nil
				case "deliver":
					pass, err := worker.Process(ctx, testNow)
					if err == nil && (pass.Skipped != 1 || pass.PingsAttempted != 0) {
						err = errors.New("late result counted as a delivery")
					}
					done <- err
				}
			}()
			ready()
			_, err := f.service.Unbind(ctx, operatorActor(), binding.ID)
			release()
			workerErr := <-done
			if err != nil {
				t.Fatal(err)
			}
			if op == "pause" {
				if !errors.Is(workerErr, healthchecks.ErrConflict) {
					t.Fatalf("late pause = %v, want conflict", workerErr)
				}
			} else if workerErr != nil {
				t.Fatal(workerErr)
			}
			f.reopen(t)
			current := f.storeBinding(t, binding.ID)
			pings := f.pingsFor(t, binding.ID)
			if current.State != domain.HealthcheckBindingUnbound || current.LastPingAt != nil ||
				len(pings) != 1 || pings[0].State != domain.HealthcheckPingExpired || pings[0].Attempts != 0 ||
				len(f.auditEvents(t, domain.AuditActionHealthcheckCheckUnbound)) != 1 {
				t.Fatal("late worker changed stopped binding, queue or audit")
			}
			f.verify(t, 2)
		})
	}
}

func TestHealthchecksOverlappingDelivery(t *testing.T) {
	t.Parallel()
	f := newTransactionFixture(t)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	f.api.setPingResult(healthchecks.PingResult{Outcome: domain.HealthcheckAttemptPermanentFailure, StatusCode: 400})
	enqueue(t, f.fixture, binding, "first")
	worker, ready, release := f.delayedWorker(t)
	done := make(chan error, 1)
	ctx := t.Context()
	go func() {
		pass, err := worker.Process(ctx, testNow)
		if err == nil && (pass.Skipped != 1 || pass.Alerts != 0 || pass.PingsAttempted != 0) {
			err = errors.New("duplicate attempt counted")
		}
		done <- err
	}()
	ready()
	enqueue(t, f.fixture, binding, "second")
	result, err := f.service.Process(ctx, testNow)
	release()
	if workerErr := <-done; workerErr != nil {
		t.Fatal(workerErr)
	}
	if err != nil || result.Failed != 2 || result.Alerts != 1 {
		t.Fatalf("overlapping pass = %+v, err = %v", result, err)
	}
	if f.storeBinding(t, binding.ID).ConsecutiveFailures != 2 || len(f.api.recordedPings()) != 3 ||
		len(f.auditEvents(t, domain.AuditActionHealthcheckPingFailed)) != 1 {
		t.Fatal("three external attempts must yield two local failures and one threshold crossing")
	}
	f.verify(t, 2)
}

func TestHealthchecksAutomaticPauseFailure(t *testing.T) {
	t.Parallel()
	f := newTransactionFixture(t)
	binding := f.createManaged(t, testNode2ID, "systemd.restart")
	enqueue(t, f.fixture, binding, "disabled")
	f.api.setPauseError(&healthchecks.APIError{Operation: "pause", Code: "server_error", Retryable: true, Err: errors.New("503")})
	result, err := f.service.Process(t.Context(), testNow)
	if err != nil || result.Paused != 0 || len(f.api.recordedPings()) != 0 {
		t.Fatalf("pause failure = %+v, err = %v", result, err)
	}
	f.reopen(t)
	current := f.storeBinding(t, binding.ID)
	if current.State != domain.HealthcheckBindingActive || current.LastErrorCode != "server_error" {
		t.Fatal("failed remote pause must retain the active state and diagnostic")
	}
	f.verify(t, 1)
	f.api.setPauseError(nil)
	result, err = f.service.Process(t.Context(), testNow.Add(time.Minute))
	pings := f.pingsFor(t, binding.ID)
	if err != nil || result.Paused != 1 || f.storeBinding(t, binding.ID).LastErrorCode != "" ||
		len(pings) != 1 || pings[0].TerminalReason != domain.HealthcheckReasonBindingPaused {
		t.Fatalf("pause retry = %+v, err = %v", result, err)
	}
	f.verify(t, 2)
}

func TestHealthchecksOrphanRequiresConfirmedAbsence(t *testing.T) {
	t.Parallel()
	var store persistence.Store
	f := newFixture(t, func(config *healthchecks.Config) {
		store = config.Store
		config.NewID = func() (string, error) {
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			return "", persistence.ErrClosed
		}
	})
	_, err := f.service.CreateCheck(t.Context(), operatorActor(), domain.HealthcheckCreateInput{
		NodeID: testNodeID, TaskType: "systemd.restart", CheckName: "managed", PeriodSeconds: 60, GraceSeconds: 30,
	})
	if !errors.Is(err, persistence.ErrClosed) || len(f.api.createdChecks()) != 1 || len(f.api.pauseCalls()) != 0 {
		t.Fatalf("lookup failure must prevent remote compensation, err = %v", err)
	}
}
