package disasterrecovery

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Quiescer is the application stop/resume hook for the disaster-recovery workflow.
type Quiescer interface {
	StopWrites(ctx context.Context) (string, map[string]any, error)
	ResumeWrites(ctx context.Context, token string) (map[string]any, error)
}

// WorkflowOps are the operations the checkpointed workflow performs, one per documented step. A
// caller can substitute a fake for a test or a deployment-specific hook; the runner never invents
// a different step order.
type WorkflowOps interface {
	StopWrites(ctx context.Context) (string, map[string]any, error)
	TakeSnapshot(ctx context.Context) (domain.DRBatch, error)
	Backup(ctx context.Context, batch domain.DRBatch) (map[string]any, error)
	RestoreTarget(ctx context.Context, batch domain.DRBatch) (domain.DRDrill, error)
	Verify(ctx context.Context, drill domain.DRDrill) (domain.DRDrill, map[string]any, error)
	ResumeWrites(ctx context.Context, token string) (map[string]any, error)
}

// DefaultWorkflowOps wires the workflow to the service's own batch, drill and freeze operations.
type DefaultWorkflowOps struct {
	service  *Service
	quiescer Quiescer
}

// NewDefaultWorkflowOps builds the production operation set.
func NewDefaultWorkflowOps(service *Service) *DefaultWorkflowOps {
	return &DefaultWorkflowOps{service: service, quiescer: service.quiescer}
}

// StopWrites freezes application writes through the configured hook.
func (o *DefaultWorkflowOps) StopWrites(ctx context.Context) (string, map[string]any, error) {
	if o.quiescer == nil {
		return "", nil, newErrorf(domain.DRCodeQuiesceUnavailable,
			"no write-freeze hook is configured; refuse to start a workflow that looks frozen")
	}
	return o.quiescer.StopWrites(ctx)
}

// TakeSnapshot produces one complete application-consistent batch.
func (o *DefaultWorkflowOps) TakeSnapshot(ctx context.Context) (domain.DRBatch, error) {
	return o.service.CreateBatch(ctx, "disaster recovery workflow")
}

// Backup commits the batch and, when a backup engine is configured, copies it off-host.
func (o *DefaultWorkflowOps) Backup(ctx context.Context, batch domain.DRBatch) (map[string]any, error) {
	if o.service.offHost == nil {
		return map[string]any{
			"batch_id":  batch.ID,
			"off_host":  "not_configured",
			"committed": "local",
		}, nil
	}
	result, err := o.service.offHost.CopyBatch(ctx, batch)
	if err != nil {
		return nil, newError(domain.DRCodeBackupEngineUnavailable,
			boundedDetail(DetailOf(err)), err)
	}
	return map[string]any{
		"batch_id":    batch.ID,
		"backend":     result.Backend,
		"repository":  result.Repository,
		"snapshot_id": result.SnapshotID,
		"reused":      result.Reused,
		"verified":    result.Verified,
	}, nil
}

// RestoreTarget restores the batch database into a fresh shadow target.
func (o *DefaultWorkflowOps) RestoreTarget(ctx context.Context, batch domain.DRBatch) (domain.DRDrill, error) {
	return o.service.RestoreShadow(ctx, batch.ID)
}

// Verify checks the application-state half of a running drill and cleans up the shadow target.
func (o *DefaultWorkflowOps) Verify(ctx context.Context, drill domain.DRDrill) (domain.DRDrill, map[string]any, error) {
	verified, err := o.service.VerifyShadow(ctx, drill)
	if err != nil {
		return verified, nil, err
	}
	return verified, map[string]any{
		"drill_id":          verified.ID,
		"database_verified": verified.DatabaseVerified,
		"state_verified":    verified.StateVerified,
		"cleanup_removed":   verified.CleanupRemoved,
		"schema_version":    verified.SchemaVersion,
		"node_shards":       verified.NodeShards,
	}, nil
}

// ResumeWrites removes the write-freeze marker the workflow created.
func (o *DefaultWorkflowOps) ResumeWrites(ctx context.Context, token string) (map[string]any, error) {
	if o.quiescer == nil {
		return nil, newErrorf(domain.DRCodeResumeFailed, "no write-freeze hook is configured")
	}
	return o.quiescer.ResumeWrites(ctx, token)
}

// RunWorkflow executes the fixed disaster-recovery steps and persists every checkpoint.
//
// The step order is stop writes -> take snapshot -> backup -> restore target -> verify -> resume
// writes. A failed step stops the run immediately; every completed step is already persisted. If the
// failure happened after writes were frozen, the runner performs a best-effort resume and records
// the cleanup in the run detail. It never rolls back a restore and never promotes a shadow target
// into production.
func (s *Service) RunWorkflow(ctx context.Context, ops WorkflowOps) (domain.DRWorkflowRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ops == nil {
		ops = NewDefaultWorkflowOps(s)
	}
	id, err := s.newID()
	if err != nil {
		return domain.DRWorkflowRun{}, newErrorf(domain.DRCodeInternal, "generate workflow id: %v", err)
	}
	started := s.now()
	run := domain.DRWorkflowRun{
		ID:        id,
		Status:    domain.DRWorkflowRunning,
		StartedAt: started,
	}
	if err := s.repo.CreateWorkflowRun(ctx, run); err != nil {
		return domain.DRWorkflowRun{}, newErrorf(domain.DRCodeInternal, "record workflow: %v", err)
	}
	var steps []domain.DRWorkflowStep
	position := 0
	freezeToken := ""

	recordStep := func(name string, status string, evidence map[string]any, stepErr error,
		started time.Time) error {
		if evidence == nil {
			evidence = map[string]any{}
		}
		step := domain.DRWorkflowStep{
			Name:      name,
			Status:    status,
			StartedAt: started,
			Evidence:  evidence,
		}
		if stepErr != nil {
			step.ErrorCode = CodeOf(stepErr)
			step.Detail = boundedDetail(DetailOf(stepErr))
		}
		step.FinishedAt = nowPtr(s.now())
		step.DurationMS = step.FinishedAt.Sub(step.StartedAt).Milliseconds()
		if err := s.repo.AppendWorkflowStep(ctx, run.ID, position, step); err != nil {
			return newErrorf(domain.DRCodeInternal, "record step %s: %v", name, err)
		}
		steps = append(steps, step)
		position++
		return nil
	}

	finish := func(status, code, detail, failedStep string) (domain.DRWorkflowRun, error) {
		run.Status = status
		run.ErrorCode = code
		run.Detail = boundedDetail(detail)
		run.FailedStep = failedStep
		run.Steps = steps
		run.FinishedAt = nowPtr(s.now())
		run.DurationMS = run.FinishedAt.Sub(started).Milliseconds()
		if err := s.repo.FinishWorkflowRun(ctx, run); err != nil {
			return run, newErrorf(domain.DRCodeInternal, "record workflow result: %v", err)
		}
		return run, nil
	}

	token, stopEvidence, stopErr := ops.StopWrites(ctx)
	if stopErr != nil {
		_ = recordStep(domain.DRStepStopWrites, domain.DRStepFailed, nil, stopErr, s.now())
		run, finishErr := finish(domain.DRWorkflowFailed, CodeOf(stopErr), DetailOf(stopErr), domain.DRStepStopWrites)
		if finishErr != nil {
			return run, errors.Join(stopErr, finishErr)
		}
		return run, stopErr
	}
	freezeToken = token
	if err := recordStep(domain.DRStepStopWrites, domain.DRStepSucceeded, stopEvidence, nil, s.now()); err != nil {
		run, finishErr := finish(domain.DRWorkflowFailed, domain.DRCodeInternal, err.Error(), domain.DRStepStopWrites)
		return run, errors.Join(err, finishErr)
	}
	run.FreezeToken = freezeToken

	batch, snapshotErr := ops.TakeSnapshot(ctx)
	if snapshotErr != nil {
		_ = recordStep(domain.DRStepTakeSnapshot, statusFor(ctx, snapshotErr), nil, snapshotErr, s.now())
		run, finishErr := finish(domain.DRWorkflowFailed, CodeOf(snapshotErr), DetailOf(snapshotErr), domain.DRStepTakeSnapshot)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepTakeSnapshot, run); finishErr != nil {
			if cleanupErr != nil {
				return run, errors.Join(snapshotErr, finishErr, cleanupErr)
			}
			return run, errors.Join(snapshotErr, finishErr)
		}
		return run, snapshotErr
	}
	run.BatchID = batch.ID
	if err := recordStep(domain.DRStepTakeSnapshot, domain.DRStepSucceeded,
		map[string]any{"batch_id": batch.ID, "members": len(batch.Members)}, nil, s.now()); err != nil {
		run, finishErr := finish(domain.DRWorkflowFailed, domain.DRCodeInternal, err.Error(), domain.DRStepTakeSnapshot)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepTakeSnapshot, run); finishErr != nil {
			return run, errors.Join(err, finishErr, cleanupErr)
		}
		return run, err
	}

	backupEvidence, backupErr := ops.Backup(ctx, batch)
	if backupErr != nil {
		if CodeOf(backupErr) == domain.DRCodeInternal {
			// The backup step is specifically the off-host copy; an unclassified engine failure is
			// reported as an engine problem rather than as an internal error.
			backupErr = newError(domain.DRCodeBackupEngineUnavailable, DetailOf(backupErr), backupErr)
		}
		_ = recordStep(domain.DRStepBackup, statusFor(ctx, backupErr), nil, backupErr, s.now())
		run, finishErr := finish(domain.DRWorkflowFailed, CodeOf(backupErr), DetailOf(backupErr), domain.DRStepBackup)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepBackup, run); finishErr != nil {
			return run, errors.Join(backupErr, finishErr, cleanupErr)
		}
		return run, backupErr
	}
	if err := recordStep(domain.DRStepBackup, domain.DRStepSucceeded, backupEvidence, nil, s.now()); err != nil {
		run, finishErr := finish(domain.DRWorkflowFailed, domain.DRCodeInternal, err.Error(), domain.DRStepBackup)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepBackup, run); finishErr != nil {
			return run, errors.Join(err, finishErr, cleanupErr)
		}
		return run, err
	}

	drill, restoreErr := ops.RestoreTarget(ctx, batch)
	if restoreErr != nil {
		_ = recordStep(domain.DRStepRestoreTarget, statusFor(ctx, restoreErr), nil, restoreErr, s.now())
		run, finishErr := finish(domain.DRWorkflowFailed, CodeOf(restoreErr), DetailOf(restoreErr), domain.DRStepRestoreTarget)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepRestoreTarget, run); finishErr != nil {
			return run, errors.Join(restoreErr, finishErr, cleanupErr)
		}
		return run, restoreErr
	}
	if err := recordStep(domain.DRStepRestoreTarget, domain.DRStepSucceeded,
		map[string]any{"drill_id": drill.ID, "shadow_root": drill.ShadowRoot}, nil, s.now()); err != nil {
		run, finishErr := finish(domain.DRWorkflowFailed, domain.DRCodeInternal, err.Error(), domain.DRStepRestoreTarget)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepRestoreTarget, run); finishErr != nil {
			return run, errors.Join(err, finishErr, cleanupErr)
		}
		return run, err
	}

	verifiedDrill, verifyEvidence, verifyErr := ops.Verify(ctx, drill)
	if verifyErr != nil {
		_ = recordStep(domain.DRStepVerify, statusFor(ctx, verifyErr), nil, verifyErr, s.now())
		run, finishErr := finish(domain.DRWorkflowFailed, CodeOf(verifyErr), DetailOf(verifyErr), domain.DRStepVerify)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepVerify, run); finishErr != nil {
			return run, errors.Join(verifyErr, finishErr, cleanupErr)
		}
		return run, verifyErr
	}
	if verifiedDrill.ID != "" && verifyEvidence != nil {
		verifyEvidence["drill_id"] = verifiedDrill.ID
	}
	if err := recordStep(domain.DRStepVerify, domain.DRStepSucceeded, verifyEvidence, nil, s.now()); err != nil {
		run, finishErr := finish(domain.DRWorkflowFailed, domain.DRCodeInternal, err.Error(), domain.DRStepVerify)
		if cleanupErr := s.cleanupResume(ctx, ops, run.FreezeToken, domain.DRStepVerify, run); finishErr != nil {
			return run, errors.Join(err, finishErr, cleanupErr)
		}
		return run, err
	}

	resumeEvidence, resumeErr := ops.ResumeWrites(ctx, freezeToken)
	if resumeErr != nil {
		_ = recordStep(domain.DRStepResumeWrites, statusFor(ctx, resumeErr), nil, resumeErr, s.now())
		run, finishErr := finish(domain.DRWorkflowFailed, CodeOf(resumeErr), DetailOf(resumeErr), domain.DRStepResumeWrites)
		if finishErr != nil {
			return run, errors.Join(resumeErr, finishErr)
		}
		return run, resumeErr
	}
	if err := recordStep(domain.DRStepResumeWrites, domain.DRStepSucceeded, resumeEvidence, nil, s.now()); err != nil {
		run, finishErr := finish(domain.DRWorkflowFailed, domain.DRCodeInternal, err.Error(), domain.DRStepResumeWrites)
		return run, errors.Join(err, finishErr)
	}
	return finish(domain.DRWorkflowSucceeded, "", "", "")
}

func (s *Service) cleanupResume(ctx context.Context, ops WorkflowOps, token, failedStep string,
	run domain.DRWorkflowRun) error {
	if token == "" || failedStep == domain.DRStepResumeWrites {
		return nil
	}
	evidence, resumeErr := ops.ResumeWrites(ctx, token)
	addition := "cleanup resume evidence: " + evidenceText(evidence)
	if resumeErr != nil {
		addition = "cleanup resume failed: " + DetailOf(resumeErr)
	}
	if err := s.repo.AppendWorkflowDetail(ctx, run.ID, addition); err != nil {
		return newErrorf(domain.DRCodeInternal, "record cleanup resume: %v", err)
	}
	return resumeErr
}

func evidenceText(evidence map[string]any) string {
	if len(evidence) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(evidence))
	for key := range evidence {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func statusFor(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return domain.DRStepInterrupted
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return domain.DRStepInterrupted
	}
	return domain.DRStepFailed
}

// Compile-time assertion that the default ops satisfy the workflow contract.
var _ WorkflowOps = (*DefaultWorkflowOps)(nil)
