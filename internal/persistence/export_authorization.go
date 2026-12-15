package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ExportAuthorizationRepository stores the MCP evidence-export preauthorizations of Issue #48.
//
// The repository is deliberately narrow. A grant is created once, read under the caller's
// administration scope, and revoked once; it is never widened, re-issued or reactivated. Expiry is
// derived from the stored instant by the domain model, so the repository never has to rewrite a
// row just because a clock passed it.
//
// The package bytes and the export jobs are deliberately absent. Issue #47 owns temporary storage,
// quotas, cleanup and the durable export task; this repository is only the authorization record
// that makes an MCP export possible at all.
type ExportAuthorizationRepository interface {
	// CreatePreauthorization stores one frozen grant. A duplicate id fails with ErrConflict; a
	// value the domain model refuses fails with ErrInvalidRecord.
	CreatePreauthorization(ctx context.Context, grant domain.ExportPreauthorization) error

	// GetPreauthorization returns one grant by id.
	GetPreauthorization(ctx context.Context, id string) (domain.ExportPreauthorization, error)

	// GetActivePreauthorization returns the newest grant for one grantee that is not revoked and
	// has not expired at the given instant. It returns ErrNotFound when no grant qualifies.
	GetActivePreauthorization(ctx context.Context, kind domain.PrincipalKind, id string,
		now domain.Timestamp) (domain.ExportPreauthorization, error)

	// ListPreauthorizations returns one cursor page, newest first.
	ListPreauthorizations(ctx context.Context, filter ExportAuthorizationFilter,
		page Page) (ExportAuthorizationPage, error)

	// RevokePreauthorization records the one-way revocation. It refuses an already revoked grant
	// with ErrConflict and an absent grant with ErrNotFound.
	RevokePreauthorization(ctx context.Context, id string, revokedAt domain.Timestamp,
		revokedBy domain.Principal, reason string) (domain.ExportPreauthorization, error)

	// ListPreauthorizationsDueForExpiryReminder returns active grants whose expiry is after now
	// and no later than before, whose one-shot reminder marker is still unset. It never returns
	// revoked, expired or already-reminded grants.
	ListPreauthorizationsDueForExpiryReminder(ctx context.Context, now, before domain.Timestamp,
		limit int) ([]domain.ExportPreauthorization, error)

	// MarkPreauthorizationReminded records the one-shot marker with a compare-and-set on the
	// expiry instant. An absent, revoked, expired or already-reminded grant is ErrConflict.
	MarkPreauthorizationReminded(ctx context.Context, id string,
		expectedExpiresAt, remindedAt domain.Timestamp) error
}

// ExportAuthorizationFilter narrows a preauthorization list.
//
// StatusExpired is evaluated against Now, so a page is consistent for one clock reading rather
// than depending on the database's wall clock.
type ExportAuthorizationFilter struct {
	GranteeKind *domain.PrincipalKind
	GranteeID   string
	Status      *domain.ExportPreauthorizationStatus
	Now         domain.Timestamp
}

// ExportAuthorizationPage is one cursor page of grants.
type ExportAuthorizationPage struct {
	Items      []domain.ExportPreauthorization
	NextCursor string
	HasMore    bool
}
