package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

func newConfirmationSession(t *testing.T, client telemetry.TaskClient) (*writeConfirmationSession, *state.TaskWriteStoreImpl, generated.Task) {
	t.Helper()
	ctx := context.Background()
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open agent state: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	writes := state.NewTaskWriteStore(db)
	task := helperRestartTask(t)
	task.Status = generated.TaskStatusClaimed
	agentID := string(*task.ClaimedByAgentID)
	session := &writeConfirmationSession{
		client: client, writes: writes, agentID: agentID, task: task, attempt: 1,
		now: time.Now, logger: nil,
	}
	return session, writes, task
}

func confirmationRequestFor(task generated.Task) WriteConfirmationRequest {
	return WriteConfirmationRequest{
		StepID:            task.Steps[0].StepID,
		SubOperation:      0,
		Operation:         task.Type,
		ParametersHash:    *task.Steps[0].ParametersHash,
		PlanBindingDigest: *task.PlanBindingDigest,
		ResourceIDs:       []string{*task.Targets[1].ScopeID},
	}
}

func TestWriteConfirmationSessionPersistsAndRejectsReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := &fakeTaskClient{}
	session, writes, task := newConfirmationSession(t, client)
	request := confirmationRequestFor(task)
	permit, err := session.ConfirmWrite(ctx, request)
	if err != nil {
		t.Fatalf("confirm write: %v", err)
	}
	if permit.ConfirmationID == "" || permit.BindingDigest == "" || permit.AuditID == "" ||
		permit.Attempt != 1 || permit.SubOperation != 0 || len(permit.ResourceIDs) != 1 {
		t.Fatalf("permit = %+v", permit)
	}
	record, err := writes.GetWrite(ctx, string(task.ID), 1, request.StepID, 0)
	if err != nil || record.State != state.TaskWriteConfirmed || record.ConfirmationID != permit.ConfirmationID ||
		record.BindingDigest != permit.BindingDigest {
		t.Fatalf("stored write record = %+v, err=%v", record, err)
	}
	if _, err := session.ConfirmWrite(ctx, request); !errors.Is(err, ErrWriteConfirmationRefused) {
		t.Fatalf("second confirm error = %v, want ErrWriteConfirmationRefused", err)
	}
	if client.confirmCalls != 1 {
		t.Fatalf("confirmation requests = %d, want 1 (duplicate must stop before CP call)", client.confirmCalls)
	}
}

func TestWriteConfirmationSessionRefusesLeaseLossExpiryAndMismatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("lease lost", func(t *testing.T) {
		client := &fakeTaskClient{confirmErr: fmt.Errorf("%w: %w", telemetry.ErrTaskLeaseLost, telemetry.ErrTaskConfirmationRefused)}
		session, writes, task := newConfirmationSession(t, client)
		unsafe := 0
		session.onUnsafeLease = func() { unsafe++ }
		_, err := session.ConfirmWrite(ctx, confirmationRequestFor(task))
		if !errors.Is(err, ErrWriteConfirmationRefused) || !errors.Is(err, telemetry.ErrTaskLeaseLost) {
			t.Fatalf("error = %v, want refused + lease lost", err)
		}
		if unsafe != 1 {
			t.Fatalf("unsafe lease callbacks = %d, want 1", unsafe)
		}
		record, getErr := writes.GetWrite(ctx, string(task.ID), 1, task.Steps[0].StepID, 0)
		if getErr != nil || record.State != state.TaskWriteRefused || record.FailureReason != "lease_lost" {
			t.Fatalf("record = %+v, err=%v", record, getErr)
		}
	})
	t.Run("expired permit", func(t *testing.T) {
		client := &fakeTaskClient{}
		client.confirmFunc = func(request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
			resources := []string{string(request.ResourceIds[0])}
			digest, digestErr := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
				TaskID: string(request.TaskID), Attempt: request.Attempt, StepID: request.StepID,
				SubOperation: request.SubOperation, AgentID: string(request.AgentID),
				Operation: request.Operation, ParametersHash: request.ParametersHash,
				PlanFingerprint: request.PlanFingerprint, PlanBindingDigest: request.PlanBindingDigest,
				ResourceIDs: resources,
			})
			if digestErr != nil {
				return generated.TaskStepConfirmation{}, digestErr
			}
			return generated.TaskStepConfirmation{
				ConfirmationID: "expired", BindingDigest: digest, AuditID: "audit-expired",
				ExpiresAt: time.Now().UTC().Add(-time.Second),
			}, nil
		}
		session, writes, task := newConfirmationSession(t, client)
		_, err := session.ConfirmWrite(ctx, confirmationRequestFor(task))
		if !errors.Is(err, ErrWriteConfirmationExpired) {
			t.Fatalf("error = %v, want ErrWriteConfirmationExpired", err)
		}
		record, getErr := writes.GetWrite(ctx, string(task.ID), 1, task.Steps[0].StepID, 0)
		if getErr != nil || record.State != state.TaskWriteRefused || record.FailureReason != "confirmation_expired" {
			t.Fatalf("record = %+v, err=%v", record, getErr)
		}
	})
	t.Run("binding mismatch", func(t *testing.T) {
		client := &fakeTaskClient{}
		client.confirmFunc = func(generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
			return generated.TaskStepConfirmation{
				ConfirmationID: "mismatch", BindingDigest: "sha256:" + "0" + "000000000000000000000000000000000000000000000000000000000000000",
				AuditID: "audit-mismatch", ExpiresAt: time.Now().UTC().Add(time.Minute),
			}, nil
		}
		session, writes, task := newConfirmationSession(t, client)
		_, err := session.ConfirmWrite(ctx, confirmationRequestFor(task))
		if !errors.Is(err, ErrWriteConfirmationRefused) {
			t.Fatalf("error = %v, want ErrWriteConfirmationRefused", err)
		}
		record, getErr := writes.GetWrite(ctx, string(task.ID), 1, task.Steps[0].StepID, 0)
		if getErr != nil || record.State != state.TaskWriteRefused || record.FailureReason != "binding_mismatch" {
			t.Fatalf("record = %+v, err=%v", record, getErr)
		}
	})
}

type failingWriteStore struct {
	state.TaskWriteStore
	beginErr   error
	confirmErr error
}

func (s failingWriteStore) BeginWrite(ctx context.Context, request state.TaskWriteRequest) error {
	if s.beginErr != nil {
		return s.beginErr
	}
	return s.TaskWriteStore.BeginWrite(ctx, request)
}

func (s failingWriteStore) MarkConfirmed(ctx context.Context, request state.TaskWriteRequest, confirmation state.TaskWriteConfirmation, now time.Time) error {
	if s.confirmErr != nil {
		return s.confirmErr
	}
	return s.TaskWriteStore.MarkConfirmed(ctx, request, confirmation, now)
}

func TestWriteConfirmationSessionFailsClosedOnPersistenceFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("begin write failure makes zero CP calls", func(t *testing.T) {
		client := &fakeTaskClient{}
		session, writes, task := newConfirmationSession(t, client)
		session.writes = failingWriteStore{TaskWriteStore: writes, beginErr: errors.New("disk full")}
		if _, err := session.ConfirmWrite(ctx, confirmationRequestFor(task)); !errors.Is(err, ErrWriteConfirmationRefused) {
			t.Fatalf("error = %v, want ErrWriteConfirmationRefused", err)
		}
		if client.confirmCalls != 0 {
			t.Fatalf("CP confirmation calls = %d, want 0", client.confirmCalls)
		}
	})
	t.Run("mark confirmed failure returns no permit", func(t *testing.T) {
		client := &fakeTaskClient{}
		session, writes, task := newConfirmationSession(t, client)
		session.writes = failingWriteStore{TaskWriteStore: writes, confirmErr: errors.New("disk full")}
		if _, err := session.ConfirmWrite(ctx, confirmationRequestFor(task)); !errors.Is(err, ErrWriteConfirmationRefused) {
			t.Fatalf("error = %v, want ErrWriteConfirmationRefused", err)
		}
		if client.confirmCalls != 1 {
			t.Fatalf("CP confirmation calls = %d, want 1", client.confirmCalls)
		}
	})
}

type slowConfirmStore struct {
	state.TaskWriteStore
	now     *time.Time
	expires time.Time
}

func (s slowConfirmStore) MarkConfirmed(ctx context.Context, request state.TaskWriteRequest, confirmation state.TaskWriteConfirmation, now time.Time) error {
	if err := s.TaskWriteStore.MarkConfirmed(ctx, request, confirmation, now); err != nil {
		return err
	}
	*s.now = s.expires.Add(time.Second)
	return nil
}

func TestWriteConfirmationSessionRefusesExpiryDuringPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := &fakeTaskClient{}
	session, writes, task := newConfirmationSession(t, client)
	current := time.Now().UTC()
	session.now = func() time.Time { return current }
	expires := current.Add(30 * time.Second)
	client.confirmFunc = func(request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
		resources := make([]string, 0, len(request.ResourceIds))
		for _, id := range request.ResourceIds {
			resources = append(resources, string(id))
		}
		digest, digestErr := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
			TaskID: string(request.TaskID), Attempt: request.Attempt, StepID: request.StepID,
			SubOperation: request.SubOperation, AgentID: string(request.AgentID),
			Operation: request.Operation, ParametersHash: request.ParametersHash,
			PlanFingerprint: request.PlanFingerprint, PlanBindingDigest: request.PlanBindingDigest,
			ResourceIDs: resources,
		})
		if digestErr != nil {
			return generated.TaskStepConfirmation{}, digestErr
		}
		return generated.TaskStepConfirmation{
			ConfirmationID: "confirmation-slow", BindingDigest: digest,
			AuditID: "audit-slow", ExpiresAt: expires,
		}, nil
	}
	session.writes = slowConfirmStore{TaskWriteStore: writes, now: &current, expires: expires}
	if _, err := session.ConfirmWrite(ctx, confirmationRequestFor(task)); !errors.Is(err, ErrWriteConfirmationExpired) {
		t.Fatalf("error = %v, want ErrWriteConfirmationExpired after slow persistence", err)
	}
	if client.confirmCalls != 1 {
		t.Fatalf("CP confirmation calls = %d, want 1", client.confirmCalls)
	}
}
