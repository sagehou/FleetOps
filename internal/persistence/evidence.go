package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// EvidenceRepository stores frozen evidence snapshots and their items (Issue #44).
//
// The repository is deliberately narrow: it creates once and reads. There is no update, no delete
// and no item-append method, so "a frozen snapshot is immutable" is a property of the storage
// surface rather than a rule a caller has to remember. Migration 0027 enforces the same rule with
// triggers, so a direct UPDATE or DELETE is refused by the database as well.
//
// Reads are all-or-nothing: ListSnapshots returns a snapshot only when every node it references is
// inside the caller's grant, and reports how many matched snapshots it had to leave out because the
// grant covered them only in part.
//
// A snapshot and its items are written in one transaction. A partially stored snapshot would be
// worse than no snapshot: a reader would see a digest that covers items the database never held.
type EvidenceRepository interface {
	// CreateSnapshot stores one frozen snapshot, its items, its declared gaps and its conflict
	// records in a single transaction. A duplicate id or item id fails with ErrConflict; a value
	// the model would refuse fails with ErrInvalidRecord.
	CreateSnapshot(ctx context.Context, snapshot domain.EvidenceSnapshot) error

	// GetSnapshot returns one stored snapshot with its items, gaps and conflicts.
	//
	// The stored content is re-verified against its digest before it is returned: a row set that no
	// longer hashes to the frozen digest is reported as ErrCorrupt instead of being handed to a
	// service as if it were intact evidence.
	GetSnapshot(ctx context.Context, id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error)

	// GetSnapshotForTask returns the newest snapshot of one task, or ErrNotFound. It is how an
	// adapter answers "is there already evidence for this task" without listing every snapshot.
	GetSnapshotForTask(ctx context.Context, taskID domain.TaskID) (domain.EvidenceSnapshot, error)

	// ListSnapshots returns one scope-filtered cursor page, newest first by default.
	//
	// The scope predicate is applied in the query before the page is cut, so an out-of-scope row
	// cannot consume a page slot or leak its existence through a cursor. A snapshot is included only
	// when the whole of it is in scope; Page.PartiallyVisible reports the ones that were not.
	ListSnapshots(ctx context.Context, filter EvidenceSnapshotFilter,
		page Page) (EvidenceSnapshotPage, error)

	// CountSnapshots reports how many snapshots a task already has. It lets the service enforce a
	// bound without listing them.
	CountSnapshots(ctx context.Context, taskID domain.TaskID) (int, error)
}

// EvidenceSnapshotFilter narrows an evidence snapshot list.
//
// Scoped, Unrestricted and the Allowed fields have the same fail-closed meaning as every other
// repository filter: a scoped filter with no grant matches nothing rather than everything. The
// service builds these fields from a resolved actor, never from request input.
type EvidenceSnapshotFilter struct {
	TaskID *domain.TaskID
	// From and To bound the collection instant, not the cutoff.
	From *domain.Timestamp
	To   *domain.Timestamp

	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// EvidenceSnapshotPage is one cursor page of snapshots.
type EvidenceSnapshotPage struct {
	Items      []domain.EvidenceSnapshot
	NextCursor string
	HasMore    bool
	// PartiallyVisible counts snapshots the filter matched that the caller's grant covers only in
	// part. They are never returned, because a snapshot is readable only when all of it is in scope.
	// A non-zero value means the answer to the caller's question cannot be given in full, so the
	// service refuses the request instead of returning a page that looks complete.
	PartiallyVisible int
}
