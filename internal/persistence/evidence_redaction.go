package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// EvidenceRedactionRepository stores two-stage redaction runs, their attachment decisions and
// quarantine records (Issue #45).
//
// The repository is deliberately narrow: it creates once and reads. There is no update, no delete
// and no "release" method, because a recorded decision is frozen and a false-positive release is an
// appended record rather than an edit. Migration 0031 enforces the same rule with triggers, so a
// direct UPDATE or DELETE is refused by the database as well.
//
// A run and everything it decided are written in one transaction. A partially stored run would be
// worse than none: a reader would see a digest covering attachment decisions the database never
// held, and the "was this attachment quarantined" question could only be answered wrongly.
type EvidenceRedactionRepository interface {
	// CreateRun stores one frozen redaction run, its document records, its attachment decisions and
	// its quarantine entries in a single transaction. A duplicate id fails with ErrConflict; a value
	// the model would refuse fails with ErrInvalidRecord.
	CreateRun(ctx context.Context, run domain.EvidenceRedactionRun) error

	// GetRun returns one stored run with its documents, attachment decisions and quarantine rows.
	//
	// The stored content is re-verified against its digest before it is returned: a row set that no
	// longer hashes to the frozen digest is reported as ErrCorrupt instead of being handed to a
	// service as if it were trustworthy.
	GetRun(ctx context.Context, id string) (domain.EvidenceRedactionRun, error)

	// ListRuns returns the runs of one snapshot, newest first. It is how an adapter answers "which
	// deliveries were prepared from this evidence" without reading every run in the instance.
	ListRuns(ctx context.Context, snapshotID domain.EvidenceSnapshotID) ([]domain.EvidenceRedactionRun, error)

	// ListQuarantine returns one page of quarantine entries that have not expired at the given
	// instant, newest first. Expired entries are retained but not listed: the record stays, the
	// report stops advertising it as active.
	ListQuarantine(ctx context.Context, filter QuarantineFilter, page Page) (QuarantinePage, error)

	// ReleaseQuarantine appends a false-positive release. It refuses a release that does not meet
	// the model's conditions and a release for an attachment whose run recorded no quarantine.
	ReleaseQuarantine(ctx context.Context, release domain.QuarantineRelease) error

	// ListQuarantineReleases returns the releases recorded for one quarantine entry, oldest first.
	// The detection stays; the releases say who cleared it, on what authority and with what rescan.
	ListQuarantineReleases(ctx context.Context, runID, attachmentID string) ([]domain.QuarantineRelease, error)
}

// QuarantineFilter narrows a quarantine report.
//
// Scoped, Unrestricted and the Allowed fields have the same fail-closed meaning as every other
// repository filter: a scoped filter with no grant matches nothing rather than everything. The
// service builds these fields from a resolved actor, never from request input.
type QuarantineFilter struct {
	// RunID and SnapshotID narrow to one preparation. Either may be nil.
	RunID      *string
	SnapshotID *domain.EvidenceSnapshotID
	// ActiveAt lists only entries that have not expired at that instant. Zero lists every entry.
	ActiveAt *domain.Timestamp
	// IncludeReleased lists entries that already have a release record.
	IncludeReleased bool

	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// QuarantinePage is one cursor page of quarantine entries.
type QuarantinePage struct {
	Items      []domain.QuarantineEntry
	NextCursor string
	HasMore    bool
	// PartiallyVisible counts quarantine rows the filter matched that the caller's grant covers only
	// in part. A non-zero value means the answer cannot be given in full, so the service refuses
	// instead of returning a page that looks complete.
	PartiallyVisible int
}
