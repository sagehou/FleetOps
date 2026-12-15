package domain

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Evidence export preauthorization (Issue #48).
//
// A preauthorization is the durable permission that lets an MCP Agent export evidence without a
// human confirming every request. It is deliberately separate from an RBAC permission: RBAC says
// which verbs a principal may perform at all, while a preauthorization says which evidence one
// Agent may package, over which scope, until when. Both are checked on every start and every
// download, and neither substitutes for the other.
//
// Three rules are structural:
//
//  1. The format is fixed to the strict-redacted ordinary ZIP. The AES-256 format exists for the
//     human-confirmed Web flow, where the one-time password can be shown once; an MCP tool result
//     is stored and replayed by a model, so the password would leak by design.
//  2. The core evidence kinds are always in the whitelist. An Agent may narrow an export to
//     optional categories, but it can never ask for a package that omits the task record, the
//     approval record, the audit interval or the node state the core rule requires.
//  3. Expiry and revocation are facts about the record, not a caller's claim. ActiveAt derives the
//     effective state from the recorded instant and revocation, so a stale stored status cannot
//     keep a grant alive.

// ExportPreauthorizationStatus is the effective state of one preauthorization.
type ExportPreauthorizationStatus string

// Declared preauthorization states.
const (
	// ExportPreauthorizationActive permits a new export before ExpiresAt.
	ExportPreauthorizationActive ExportPreauthorizationStatus = "active"
	// ExportPreauthorizationRevoked was withdrawn by an authorized human.
	ExportPreauthorizationRevoked ExportPreauthorizationStatus = "revoked"
	// ExportPreauthorizationExpired reached ExpiresAt without being revoked.
	ExportPreauthorizationExpired ExportPreauthorizationStatus = "expired"
)

// ExportPreauthorizationStatusValues lists every effective state once.
var ExportPreauthorizationStatusValues = []ExportPreauthorizationStatus{
	ExportPreauthorizationActive,
	ExportPreauthorizationRevoked,
	ExportPreauthorizationExpired,
}

// IsKnownExportPreauthorizationStatus reports whether the value is a declared state.
func IsKnownExportPreauthorizationStatus(status ExportPreauthorizationStatus) bool {
	for _, candidate := range ExportPreauthorizationStatusValues {
		if candidate == status {
			return true
		}
	}
	return false
}

// CoreExportEvidenceKinds are the categories every preauthorization carries.
//
// The list is fixed rather than configurable because it repeats the #44 core rule: a package that
// omits these is not a smaller complete package, it is a different claim. The set is the union of
// the conditional core kinds, so a grant that covers a task without a plan is still valid even
// though that one snapshot does not produce an approval item.
var CoreExportEvidenceKinds = []EvidenceKind{
	EvidenceKindNodeStatus,
	EvidenceKindTaskRecord,
	EvidenceKindApprovalRecord,
	EvidenceKindAuditChainPosition,
}

// IsCoreExportEvidenceKind reports whether a category is always present in a grant.
func IsCoreExportEvidenceKind(kind EvidenceKind) bool {
	for _, candidate := range CoreExportEvidenceKinds {
		if candidate == kind {
			return true
		}
	}
	return false
}

// NormalizeExportCategories returns the declared, de-duplicated and sorted category set with the
// fixed core kinds included.
//
// It is used on the write path and again when a request narrows a grant, so both paths apply the
// same rule and a stored grant can never be constructed without the core set.
func NormalizeExportCategories(categories []EvidenceKind) ([]EvidenceKind, error) {
	seen := make(map[EvidenceKind]struct{}, len(categories)+len(CoreExportEvidenceKinds))
	for _, kind := range categories {
		if !IsKnownEvidenceKind(kind) {
			return nil, fmt.Errorf("%w: undeclared evidence category %q",
				ErrEvidenceInvalid, kind)
		}
		seen[kind] = struct{}{}
	}
	for _, kind := range CoreExportEvidenceKinds {
		seen[kind] = struct{}{}
	}
	out := make([]EvidenceKind, 0, len(seen))
	for _, kind := range EvidenceKindValues {
		if _, present := seen[kind]; present {
			out = append(out, kind)
		}
	}
	return out, nil
}

// ExportPreauthorization is one durable grant to one Agent.
//
// Scope is frozen at creation: a later widening of the Agent's RBAC scope does not widen this
// grant, and a later narrowing of the Agent's scope is checked on every use. The grant therefore
// never becomes a permission that outlives the principal it was issued to.
type ExportPreauthorization struct {
	ID string
	// GranteeKind and GranteeID name the principal the grant was issued to. An Agent grant also
	// records OwningUserID, which is what makes same-user sharing auditable.
	GranteeKind PrincipalKind
	GranteeID   string
	// OwningUserID is the Agent's owning user for an Agent grant. It is nil for a user grant.
	OwningUserID *UserID
	// Scope is the frozen narrowing. It is always a subset of the grantee's scope at creation.
	Scope []ResourceScope
	// Categories is the evidence whitelist, containing every core kind.
	Categories []EvidenceKind
	// Format is always strict_redacted_zip.
	Format ExportFormat
	// AllowUnscanned is the Owner/Admin policy confirmation for the Q294 exception: a
	// passphrase-protected archive may travel unchanged in the ordinary ZIP and is marked
	// Unscanned. It never admits an ordinary unscanned binary attachment.
	AllowUnscanned bool
	// Note is a safe operator reason, never untrusted content.
	Note      string
	CreatedBy Principal
	CreatedAt Timestamp
	ExpiresAt Timestamp
	// ExpiryRemindedAt is the one-shot marker written after the Owner/Admin expiry reminder was
	// accepted by the notification port. It is never rewritten and never extends ExpiresAt.
	ExpiryRemindedAt *Timestamp
	// RevokedAt is set exactly once. A revoked grant is never reactivated.
	RevokedAt    *Timestamp
	RevokedBy    *Principal
	RevokeReason string
}

// ExportPreauthorizationRequest is the validated input NewExportPreauthorization freezes.
type ExportPreauthorizationRequest struct {
	ID           string
	Grantee      Principal
	OwningUserID *UserID
	Scope        []ResourceScope
	Categories   []EvidenceKind
	// AllowUnscanned is the explicit Owner/Admin Q294 policy confirmation.
	AllowUnscanned bool
	Note           string
	CreatedBy      Principal
	ExpiresAt      Timestamp
}

// MaxExportPreauthorizationNote bounds the operator note.
const MaxExportPreauthorizationNote = 512

// NewExportPreauthorization validates and freezes one grant.
func NewExportPreauthorization(request ExportPreauthorizationRequest,
	now Timestamp) (*ExportPreauthorization, error) {
	if strings.TrimSpace(request.ID) == "" {
		return nil, errors.New("an export preauthorization id is required")
	}
	if !isKnownPrincipalKind(request.Grantee.Kind) || strings.TrimSpace(request.Grantee.ID) == "" {
		return nil, errors.New("an export preauthorization requires a valid grantee")
	}
	if request.Grantee.Kind == contract.PrincipalKindAgent {
		if request.OwningUserID == nil || strings.TrimSpace(*request.OwningUserID) == "" {
			return nil, errors.New("an Agent export preauthorization requires its owning user")
		}
	} else if request.OwningUserID != nil {
		return nil, errors.New("only an Agent export preauthorization carries an owning user")
	}
	if !isKnownPrincipalKind(request.CreatedBy.Kind) || strings.TrimSpace(request.CreatedBy.ID) == "" {
		return nil, errors.New("an export preauthorization requires a valid creator")
	}
	if now.IsZero() {
		return nil, errZeroTimestamp
	}
	if request.ExpiresAt.IsZero() || !request.ExpiresAt.After(now) {
		return nil, errors.New("an export preauthorization must expire after it is created")
	}
	if len(request.Scope) == 0 {
		return nil, errors.New("an export preauthorization requires a non-empty scope")
	}
	scope, err := normalizeExportScope(request.Scope)
	if err != nil {
		return nil, err
	}
	categories, err := NormalizeExportCategories(request.Categories)
	if err != nil {
		return nil, err
	}
	note := strings.TrimSpace(request.Note)
	if len(note) > MaxExportPreauthorizationNote {
		return nil, fmt.Errorf("the export preauthorization note exceeds %d characters",
			MaxExportPreauthorizationNote)
	}
	grant := &ExportPreauthorization{
		ID:           request.ID,
		GranteeKind:  request.Grantee.Kind,
		GranteeID:    request.Grantee.ID,
		OwningUserID: copyUserID(request.OwningUserID),
		Scope:        scope,
		Categories:   categories,
		Format:       contract.ExportFormatStrictRedactedZip,
		Note:         note,
		CreatedBy:    request.CreatedBy,
		CreatedAt:    now.UTC(),
		ExpiresAt:    request.ExpiresAt.UTC(),
	}
	grant.AllowUnscanned = request.AllowUnscanned
	if err := grant.Validate(); err != nil {
		return nil, err
	}
	return grant, nil
}

// Validate checks the frozen record is interpretable and internally consistent.
func (p ExportPreauthorization) Validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return errors.New("an export preauthorization id is required")
	}
	if !isKnownPrincipalKind(p.GranteeKind) || strings.TrimSpace(p.GranteeID) == "" {
		return errors.New("an export preauthorization requires a valid grantee")
	}
	if p.GranteeKind == contract.PrincipalKindAgent {
		if p.OwningUserID == nil || strings.TrimSpace(*p.OwningUserID) == "" {
			return errors.New("an Agent export preauthorization requires its owning user")
		}
	} else if p.OwningUserID != nil {
		return errors.New("only an Agent export preauthorization carries an owning user")
	}
	if p.Format != contract.ExportFormatStrictRedactedZip {
		return fmt.Errorf("an MCP export preauthorization must use %q, not %q",
			contract.ExportFormatStrictRedactedZip, p.Format)
	}
	if p.CreatedAt.IsZero() || p.ExpiresAt.IsZero() {
		return errors.New("an export preauthorization requires created and expiry instants")
	}
	if !p.ExpiresAt.After(p.CreatedAt) {
		return errors.New("an export preauthorization must expire after it is created")
	}
	if len(p.Scope) == 0 {
		return errors.New("an export preauthorization requires a non-empty scope")
	}
	if _, err := normalizeExportScope(p.Scope); err != nil {
		return err
	}
	if len(p.Categories) == 0 {
		return errors.New("an export preauthorization requires an evidence whitelist")
	}
	seen := make(map[EvidenceKind]struct{}, len(p.Categories))
	for _, kind := range p.Categories {
		if !IsKnownEvidenceKind(kind) {
			return fmt.Errorf("undeclared evidence category %q", kind)
		}
		if _, duplicate := seen[kind]; duplicate {
			return fmt.Errorf("evidence category %q is repeated", kind)
		}
		seen[kind] = struct{}{}
	}
	for _, kind := range CoreExportEvidenceKinds {
		if _, present := seen[kind]; !present {
			return fmt.Errorf("the core evidence category %q is missing", kind)
		}
	}
	if len(p.Note) > MaxExportPreauthorizationNote {
		return errors.New("the export preauthorization note exceeds its bound")
	}
	if p.ExpiryRemindedAt != nil {
		if p.ExpiryRemindedAt.IsZero() || p.ExpiryRemindedAt.Before(p.CreatedAt) ||
			!p.ExpiryRemindedAt.Before(p.ExpiresAt) {
			return errors.New("an export preauthorization expiry reminder must land before expiry")
		}
	}
	if p.RevokedAt != nil {
		if p.RevokedAt.IsZero() || p.RevokedAt.Before(p.CreatedAt) {
			return errors.New("an export preauthorization revocation instant is invalid")
		}
		if p.RevokedBy == nil || strings.TrimSpace(p.RevokedBy.ID) == "" ||
			!isKnownPrincipalKind(p.RevokedBy.Kind) {
			return errors.New("an export preauthorization revocation requires the revoking principal")
		}
		reason := strings.TrimSpace(p.RevokeReason)
		if reason == "" {
			return errors.New("an export preauthorization revocation requires a reason")
		}
		if len(reason) > MaxExportPreauthorizationNote {
			return errors.New("the export preauthorization revocation reason exceeds its bound")
		}
	} else if p.RevokedBy != nil || strings.TrimSpace(p.RevokeReason) != "" {
		return errors.New("an export preauthorization carries revocation fields without a revocation instant")
	}
	if p.ExpiryRemindedAt != nil && p.RevokedAt != nil && p.ExpiryRemindedAt.After(*p.RevokedAt) {
		return errors.New("an export preauthorization expiry reminder cannot land after revocation")
	}
	return nil
}

// StatusAt reports the effective state at one instant.
//
// A stored row is never rewritten just because it expired: the effective state is derived from
// the recorded expiry, so a clock is the only input and a stale row cannot keep the grant alive.
func (p ExportPreauthorization) StatusAt(now Timestamp) ExportPreauthorizationStatus {
	switch {
	case p.RevokedAt != nil:
		return ExportPreauthorizationRevoked
	case !now.Before(p.ExpiresAt):
		return ExportPreauthorizationExpired
	default:
		return ExportPreauthorizationActive
	}
}

// ActiveAt reports whether a new export may start at the instant.
func (p ExportPreauthorization) ActiveAt(now Timestamp) bool {
	return p.StatusAt(now) == ExportPreauthorizationActive
}

// AllowsCategory reports whether the whitelist contains one category.
func (p ExportPreauthorization) AllowsCategory(kind EvidenceKind) bool {
	for _, candidate := range p.Categories {
		if candidate == kind {
			return true
		}
	}
	return false
}

// CoversScope reports whether the grant's frozen scope contains every target entry.
//
// It is the exact-identity form used for instance, group and resource scopes. Node targets are
// resolved by the service, which can look up a node's group; keeping that lookup out of the domain
// is what stops this method from depending on storage while still making the exact rules local.
func (p ExportPreauthorization) CoversScope(targets []ResourceScope) bool {
	granted := make(map[ResourceScope]struct{}, len(p.Scope))
	instance := false
	for _, scope := range p.Scope {
		if scope.Type == contract.ScopeTypeInstance {
			instance = true
			continue
		}
		granted[scope] = struct{}{}
	}
	for _, target := range targets {
		if target.Type == contract.ScopeTypeNode {
			// A node entry is only covered exactly here; group membership is resolved by the
			// service, which refuses a node target it cannot resolve rather than guessing.
			if _, exact := granted[target]; exact {
				continue
			}
			if instance {
				continue
			}
			return false
		}
		if instance {
			continue
		}
		if _, exact := granted[target]; !exact {
			return false
		}
	}
	return true
}

// Revoke withdraws the grant. Revocation is one-way and terminal.
func (p *ExportPreauthorization) Revoke(by Principal, reason string, now Timestamp) error {
	if p == nil {
		return errors.New("export preauthorization is nil")
	}
	if !isKnownPrincipalKind(by.Kind) || strings.TrimSpace(by.ID) == "" {
		return errors.New("a valid revoking principal is required")
	}
	if p.RevokedAt != nil {
		return errors.New("the export preauthorization is already revoked")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return errors.New("a revocation reason is required")
	}
	if len(reason) > MaxExportPreauthorizationNote {
		return fmt.Errorf("the revocation reason exceeds %d characters",
			MaxExportPreauthorizationNote)
	}
	revokedAt := now.UTC()
	if revokedAt.IsZero() || revokedAt.Before(p.CreatedAt) {
		return errors.New("the revocation instant is invalid")
	}
	p.RevokedAt = &revokedAt
	revokedBy := by
	p.RevokedBy = &revokedBy
	p.RevokeReason = reason
	return nil
}

// normalizeExportScope validates, de-duplicates and sorts a scope list.
func normalizeExportScope(scope []ResourceScope) ([]ResourceScope, error) {
	seen := make(map[ResourceScope]struct{}, len(scope))
	out := make([]ResourceScope, 0, len(scope))
	for _, entry := range scope {
		validated, err := NewResourceScope(entry.Type, entry.ID)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[validated]; duplicate {
			continue
		}
		seen[validated] = struct{}{}
		out = append(out, validated)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// copyUserID copies an optional owning user identity.
func copyUserID(value *UserID) *UserID {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// Audit actions added by the MCP evidence export surface.
const (
	// AuditActionEvidenceExportPreauthorized records a new grant.
	AuditActionEvidenceExportPreauthorized = "evidence.export_preauthorized"
	// AuditActionEvidenceExportPreauthorizationRevoked records a withdrawn grant.
	AuditActionEvidenceExportPreauthorizationRevoked = "evidence.export_preauthorization_revoked"
	// AuditActionEvidenceExportCompleted records a sealed MCP package. The start, failure,
	// cancellation and download actions are shared with Issue #47's durable job ledger.
	AuditActionEvidenceExportCompleted = "evidence.export_completed"
	// AuditActionEvidenceExportDenied records a refused start or download.
	AuditActionEvidenceExportDenied = "evidence.export_denied"
	// AuditActionEvidenceExportPreauthorizationExpiryReminded records the one-shot expiry
	// reminder sent to the Owner/Admin notification channel before the grant expires.
	AuditActionEvidenceExportPreauthorizationExpiryReminded = "evidence.export_preauthorization_expiry_reminded"
)
