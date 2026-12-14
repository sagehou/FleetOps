package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// DisasterRecoveryRepository stores application-consistent backup batches, their required member
// rows, the restore drills that tested them and the checkpointed disaster-recovery workflow runs.
//
// It is a separate repository rather than another method on Store because the lifecycle is
// operational metadata, not an application aggregate: a batch is created by the recovery tool,
// not by a REST service, and its rows must remain readable while the live database is being
// restored. The batch member rows are the storage rule that makes "both sides or unavailable"
// explicit: an available batch has exactly the database and application-state members.
type DisasterRecoveryRepository interface {
	// CreateBatch inserts one batch attempt and any members it already holds. A batch starts in
	// the creating state; the caller adds members as each side is produced and verified.
	CreateBatch(ctx context.Context, batch domain.DRBatch) error

	// AddBatchMember records one verified member. A duplicate member name is a conflict, never an
	// overwrite: replacing a checksum after the fact would hide which file the batch actually
	// captured.
	AddBatchMember(ctx context.Context, batchID string, member domain.DRBatchMember) error

	// FinishBatch records the terminal state, the counters and the stable reason. Finishing an
	// available batch requires both required member rows.
	FinishBatch(ctx context.Context, batchID, status, errorCode, detail string,
		finishedAt domain.Timestamp, schemaVersion int64, nodeShards int, totalSizeBytes int64) error

	// MarkBatchUnavailable downgrades a batch that claimed available after a later member read
	// failed. It is the durable "a missing half is unavailable" rule, not a delete.
	MarkBatchUnavailable(ctx context.Context, batchID, errorCode, detail string,
		finishedAt domain.Timestamp) error

	// GetBatch returns one batch with its members, or ErrNotFound.
	GetBatch(ctx context.Context, batchID string) (domain.DRBatch, error)

	// ListBatches returns one newest-first cursor page. The cursor is opaque.
	ListBatches(ctx context.Context, page Page) (domain.DRBatchPage, error)

	// DeleteBatch removes one batch and, by cascade, its members, drills and workflows. It is only
	// called by retention after the files have been removed; a missing row is ErrNotFound.
	DeleteBatch(ctx context.Context, batchID string) error

	// CreateDrill records one drill attempt in the running state.
	CreateDrill(ctx context.Context, drill domain.DRDrill) error

	// FinishDrill records the terminal drill result and its verification counters.
	FinishDrill(ctx context.Context, drill domain.DRDrill) error

	// LatestDrill returns the newest drill for one batch, or ErrNotFound.
	LatestDrill(ctx context.Context, batchID string) (domain.DRDrill, error)

	// CreateWorkflowRun records one workflow attempt in the running state.
	CreateWorkflowRun(ctx context.Context, run domain.DRWorkflowRun) error

	// AppendWorkflowStep persists one checkpoint. The position is the step's order in the fixed
	// workflow; a duplicate position is a conflict.
	AppendWorkflowStep(ctx context.Context, workflowID string, position int,
		step domain.DRWorkflowStep) error

	// FinishWorkflowRun records the terminal run state and the failed step, if any.
	FinishWorkflowRun(ctx context.Context, run domain.DRWorkflowRun) error

	// AppendWorkflowDetail appends bounded cleanup detail to a finished run. It is used when a
	// workflow fails after writes were frozen: the run stays terminal with the original failure code
	// and the best-effort resume is recorded as additional evidence.
	AppendWorkflowDetail(ctx context.Context, workflowID, addition string) error

	// GetWorkflowRun returns one run with its persisted checkpoints, or ErrNotFound.
	GetWorkflowRun(ctx context.Context, workflowID string) (domain.DRWorkflowRun, error)

	// LatestWorkflowRun returns the newest workflow, or ErrNotFound.
	LatestWorkflowRun(ctx context.Context) (domain.DRWorkflowRun, error)
}
