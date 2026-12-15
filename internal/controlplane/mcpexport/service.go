// Package mcpexport implements the MCP evidence-export surface of Issue #48.
//
// The package owns three things and deliberately not a fourth:
//
//   - preauthorization: a durable, scope-frozen, category-whitelisted grant to one Agent, with
//     one-way revocation and a recorded expiry;
//   - orchestration: start returns before packaging, progress is queryable, and cancellation is
//     cooperative at checkpoints;
//   - delivery policy: only the strict-redacted ordinary ZIP is produced, the complete-file
//     SHA-256 and sidecar travel with it, and the small/large threshold selects MCP resource
//     delivery or an authenticated HTTPS link.
//
// It does not own durable export-job storage, temporary-directory quotas or cleanup. Issue #47
// owns those; SnapshotPackager and the job state are the seam, and docs/MCP-EXPORT.md records the
// boundary so a later worker can replace the in-memory store without changing an MCP handler or a
// preauthorization rule.
package mcpexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/evidencepkg"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Defaults for the MCP export surface.
const (
	// DefaultResourceThreshold is the documented MCP resource/HTTPS cutoff.
	DefaultResourceThreshold int64 = 5 * 1024 * 1024
	// DefaultRetention is the default lifetime of a prepared package. Issue #47 owns the
	// configurable production policy; this value keeps the seam honest and bounded.
	DefaultRetention = 24 * time.Hour
	// DefaultValidityDays is the preauthorization validity when a caller names none.
	DefaultValidityDays = 90
	// MaxValidityDays bounds a custom preauthorization duration at ten years, which is long
	// enough for any documented policy and short enough to avoid an accidental open-ended grant.
	MaxValidityDays = 3650
	// MinValidityDays is one day. Zero is not a grant duration.
	MinValidityDays = 1
)

// Config wires the export service.
//
// The narrow readers are the repositories the service actually uses. Production passes the SQLite
// repositories; a test can pass a small fake without implementing the whole persistence contract.
type Config struct {
	// Tasks reads the evidence task a job covers.
	Tasks TaskReader
	// Audit reads the audit interval a frozen snapshot names.
	Audit AuditReader
	// Agents validates a grant's Agent and refreshes an Agent actor before a checkpoint.
	Agents AgentReader
	// Users validates the owning account of an Agent grant.
	Users UserReader
	// Nodes and NodeGroups resolve node-group membership for scope coverage.
	Nodes      NodeReader
	NodeGroups NodeGroupReader
	// Grants stores the durable preauthorizations.
	Grants persistence.ExportAuthorizationRepository
	// Snapshots and Redaction are the #44/#45 gates the packager consumes.
	Snapshots app.EvidenceSnapshotService
	Redaction app.EvidenceRedactionService
	// Auditor records every grant change, start, completion, failure, cancellation and download.
	Auditor app.AuditService
	// Denials records an authz.denied event for a refused call, when configured.
	Denials app.DenialRecorder
	// Clock supplies all instants. Nil uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// WorkDir is the private directory holding package bytes. It is created 0700 and files are
	// written 0600. Empty uses a directory under the system temporary directory.
	WorkDir string
	// PublicOrigin is used to build the HTTPS download link. Empty leaves a relative path.
	PublicOrigin string
	// ResourceThreshold is the largest ZIP returned through an MCP resource. Zero uses 5 MiB.
	ResourceThreshold int64
	// Retention is the prepared-package lifetime. Zero uses 24 hours.
	Retention time.Duration
	// Packager builds the ZIP. Nil uses SnapshotPackager over the configured #44/#45 services.
	Packager Packager
	// ResolveActor re-reads an Agent's current permissions and scopes. It is called before every
	// packaging checkpoint and before every download, so a revoked Agent or narrowed grant stops
	// work without waiting for a new MCP request. A nil resolver still re-reads the grant and the
	// Agent identity, but trusts the actor's permission snapshot for the request's lifetime.
	ResolveActor func(ctx context.Context, actor app.Actor) (app.Actor, error)
	// Logger receives operational lines without evidence content.
	Logger *slog.Logger
}

// Service implements app.EvidenceExportService.
type Service struct {
	tasks        TaskReader
	agents       AgentReader
	users        UserReader
	grants       persistence.ExportAuthorizationRepository
	auditor      app.AuditService
	denials      app.DenialRecorder
	clock        domain.Clock
	newID        func() (string, error)
	workDir      string
	publicOrigin string
	threshold    int64
	retention    time.Duration
	packager     Packager
	resolve      func(ctx context.Context, actor app.Actor) (app.Actor, error)
	logger       *slog.Logger
	coverage     scopeCoverage

	mu          sync.Mutex
	jobs        map[domain.ExportID]*jobState
	idempotency map[string]domain.ExportID
}

var _ app.EvidenceExportService = (*Service)(nil)

// New validates and builds the export service.
func New(config Config) (*Service, error) {
	switch {
	case config.Tasks == nil:
		return nil, errors.New("mcpexport: a task reader is required")
	case config.Agents == nil:
		return nil, errors.New("mcpexport: an Agent reader is required")
	case config.Users == nil:
		return nil, errors.New("mcpexport: a user reader is required")
	case config.Nodes == nil:
		return nil, errors.New("mcpexport: a node reader is required")
	case config.NodeGroups == nil:
		return nil, errors.New("mcpexport: a node-group reader is required")
	case config.Grants == nil:
		return nil, errors.New("mcpexport: a preauthorization repository is required")
	case config.Snapshots == nil:
		return nil, errors.New("mcpexport: an evidence snapshot service is required")
	case config.Redaction == nil:
		return nil, errors.New("mcpexport: an evidence redaction service is required")
	case config.Auditor == nil:
		return nil, errors.New("mcpexport: an audit service is required")
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	newID := config.NewID
	if newID == nil {
		newID = idgen.UUID
	}
	workDir := strings.TrimSpace(config.WorkDir)
	if workDir == "" {
		workDir = filepath.Join(os.TempDir(), "fleetops-mcp-exports")
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, fmt.Errorf("mcpexport: create work directory: %w", err)
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		return nil, fmt.Errorf("mcpexport: protect work directory: %w", err)
	}
	threshold := config.ResourceThreshold
	if threshold <= 0 {
		threshold = DefaultResourceThreshold
	}
	retention := config.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	service := &Service{
		tasks:        config.Tasks,
		agents:       config.Agents,
		users:        config.Users,
		grants:       config.Grants,
		auditor:      config.Auditor,
		denials:      config.Denials,
		clock:        clock,
		newID:        newID,
		workDir:      workDir,
		publicOrigin: strings.TrimRight(config.PublicOrigin, "/"),
		threshold:    threshold,
		retention:    retention,
		packager:     config.Packager,
		resolve:      config.ResolveActor,
		logger:       logger,
		jobs:         make(map[domain.ExportID]*jobState),
		idempotency:  make(map[string]domain.ExportID),
	}
	service.coverage = scopeCoverage{nodes: config.Nodes, groups: config.NodeGroups}
	if service.packager == nil {
		service.packager = &SnapshotPackager{
			Tasks:     config.Tasks,
			Audit:     config.Audit,
			Snapshots: config.Snapshots,
			Redaction: config.Redaction,
			Clock:     clock,
		}
	}
	return service, nil
}

// now returns the service instant.
func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// CreatePreauthorization issues one Owner/Admin grant.
func (s *Service) CreatePreauthorization(ctx context.Context, actor app.Actor,
	input app.ExportPreauthorizationInput) (domain.ExportPreauthorization, error) {
	if err := s.requireAdministrator(actor); err != nil {
		s.recordDenial(ctx, actor, "export_preauthorization_not_permitted")
		return domain.ExportPreauthorization{}, err
	}
	if strings.TrimSpace(string(input.AgentID)) == "" {
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"an Agent id is required")
	}
	agent, err := s.agents.GetAgentIdentity(ctx, input.AgentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeNotFound,
				"the Agent was not found")
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("read export grant Agent: %w", err)
	}
	if !agent.IsActive() {
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the Agent is not active")
	}
	if strings.TrimSpace(string(agent.OwningUserID)) == "" {
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the Agent has no owning user")
	}
	owner, err := s.users.GetUser(ctx, agent.OwningUserID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeNotFound,
				"the Agent's owning user was not found")
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("read export grant owner: %w", err)
	}
	if owner.Status != persistence.UserStatusActive {
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the Agent's owning user is not active")
	}

	scope := append([]domain.ResourceScope(nil), input.Scope...)
	if len(scope) == 0 {
		scope = append([]domain.ResourceScope(nil), agent.EffectiveScope...)
	}
	if len(scope) == 0 {
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the Agent has no effective resource scope to inherit")
	}
	if err := s.coverage.requireScopeEntries(ctx, agent.EffectiveScope, scope); err != nil {
		return domain.ExportPreauthorization{}, err
	}
	if actor.Role != domain.RoleOwner {
		// An Admin may only issue grants inside their own administration scope. Owner is checked
		// above by the role requirement; an Owner without an instance scope still needs coverage.
		if err := s.coverage.requireScopeEntries(ctx, actor.Scopes, scope); err != nil {
			s.recordDenial(ctx, actor, "export_preauthorization_scope_not_granted")
			return domain.ExportPreauthorization{}, err
		}
	} else if !actor.HasInstanceScope() {
		if err := s.coverage.requireScopeEntries(ctx, actor.Scopes, scope); err != nil {
			s.recordDenial(ctx, actor, "export_preauthorization_scope_not_granted")
			return domain.ExportPreauthorization{}, err
		}
	}

	now := s.now()
	expires, err := grantExpiry(now, input.ExpiresAt, input.ValidityDays)
	if err != nil {
		return domain.ExportPreauthorization{}, err
	}
	id, err := s.newID()
	if err != nil {
		return domain.ExportPreauthorization{}, fmt.Errorf("generate export preauthorization id: %w", err)
	}
	ownerID := agent.OwningUserID
	grant, err := domain.NewExportPreauthorization(domain.ExportPreauthorizationRequest{
		ID:           id,
		Grantee:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: agent.ID},
		OwningUserID: &ownerID,
		Scope:        scope,
		Categories:   input.Categories,
		Note:         input.Note,
		CreatedBy:    actor.Principal,
		ExpiresAt:    expires,
	}, now)
	if err != nil {
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
			err.Error())
	}
	if err := s.grants.CreatePreauthorization(ctx, *grant); err != nil {
		if errors.Is(err, persistence.ErrConflict) {
			return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeConflict,
				"the export preauthorization already exists")
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("store export preauthorization: %w", err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportPreauthorized,
		contract.AuditOutcomeSuccess, grant.Scope, map[string]any{
			"preauthorization_id": grant.ID,
			"agent_id":            grant.GranteeID,
			"owning_user_id":      string(agent.OwningUserID),
			"expires_at":          grant.ExpiresAt.UTC().Format(time.RFC3339),
			"categories":          categoryStrings(grant.Categories),
			"format":              string(grant.Format),
			"scope":               scopesString(grant.Scope),
		}); err != nil {
		return domain.ExportPreauthorization{}, err
	}
	return *grant, nil
}

// ListPreauthorizations returns the grants the caller may administer.
func (s *Service) ListPreauthorizations(ctx context.Context, actor app.Actor,
	filter app.ExportPreauthorizationFilter, page app.PageRequest) (app.ListResult[domain.ExportPreauthorization], error) {
	if err := s.requireAdministrator(actor); err != nil {
		s.recordDenial(ctx, actor, "export_preauthorization_not_permitted")
		return app.ListResult[domain.ExportPreauthorization]{}, err
	}
	storeFilter := persistence.ExportAuthorizationFilter{
		GranteeID: strings.TrimSpace(string(filter.AgentID)),
		Now:       s.now(),
	}
	if storeFilter.GranteeID != "" {
		kind := contract.PrincipalKindAgent
		storeFilter.GranteeKind = &kind
	}
	if filter.Status != nil {
		storeFilter.Status = filter.Status
	}
	result, err := s.grants.ListPreauthorizations(ctx, storeFilter, persistence.Page{
		Cursor: page.Cursor,
		Limit:  page.Limit,
	})
	if err != nil {
		if errors.Is(err, persistence.ErrEmptyPage) {
			return app.ListResult[domain.ExportPreauthorization]{}, app.NewAuthError(
				app.AuthCodeValidationFailed, "the page cursor is invalid")
		}
		return app.ListResult[domain.ExportPreauthorization]{}, fmt.Errorf("list export preauthorizations: %w", err)
	}
	items := make([]domain.ExportPreauthorization, 0, len(result.Items))
	for _, grant := range result.Items {
		if actor.HasInstanceScope() || s.coverage.scopesCover(ctx, actor.Scopes, grant.Scope) {
			items = append(items, grant)
		}
	}
	return app.ListResult[domain.ExportPreauthorization]{
		Items: items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      page.Limit,
		},
	}, nil
}

// RevokePreauthorization withdraws a grant immediately.
func (s *Service) RevokePreauthorization(ctx context.Context, actor app.Actor, id string,
	reason string) (domain.ExportPreauthorization, error) {
	if err := s.requireAdministrator(actor); err != nil {
		s.recordDenial(ctx, actor, "export_preauthorization_not_permitted")
		return domain.ExportPreauthorization{}, err
	}
	grant, err := s.grants.GetPreauthorization(ctx, strings.TrimSpace(id))
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeNotFound,
				"the export preauthorization was not found")
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("read export preauthorization: %w", err)
	}
	if !actor.HasInstanceScope() && !s.coverage.scopesCover(ctx, actor.Scopes, grant.Scope) {
		s.recordDenial(ctx, actor, "export_preauthorization_scope_not_granted")
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the export preauthorization is outside the caller's administration scope")
	}
	revoked, err := s.grants.RevokePreauthorization(ctx, grant.ID, s.now(), actor.Principal, reason)
	if err != nil {
		if errors.Is(err, persistence.ErrConflict) {
			return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeConflict,
				"the export preauthorization is already revoked")
		}
		if errors.Is(err, persistence.ErrInvalidRecord) {
			return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed,
				"the export preauthorization revocation is invalid")
		}
		return domain.ExportPreauthorization{}, fmt.Errorf("revoke export preauthorization: %w", err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportPreauthorizationRevoked,
		contract.AuditOutcomeSuccess, revoked.Scope, map[string]any{
			"preauthorization_id": revoked.ID,
			"agent_id":            revoked.GranteeID,
			"reason":              revoked.RevokeReason,
			"revoked_at":          revoked.RevokedAt.UTC().Format(time.RFC3339),
		}); err != nil {
		return domain.ExportPreauthorization{}, err
	}
	return revoked, nil
}

// StartExport admits one asynchronous export.
func (s *Service) StartExport(ctx context.Context, actor app.Actor,
	input app.ExportStartInput) (app.IdempotentResult[app.ExportJob], error) {
	if err := s.requireExportPermission(actor); err != nil {
		s.recordDenial(ctx, actor, "export_permission_not_granted")
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	actor, err := s.refreshActor(ctx, actor)
	if err != nil {
		s.recordDenial(ctx, actor, "export_actor_not_active")
		return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
			app.ExportReasonPreauthorizationRequired, err)
	}
	if strings.TrimSpace(string(input.TaskID)) == "" {
		return app.IdempotentResult[app.ExportJob]{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a task id is required")
	}
	if key := strings.TrimSpace(input.IdempotencyKey); key != "" &&
		(len(key) < 8 || len(key) > 128) {
		return app.IdempotentResult[app.ExportJob]{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the idempotency key must be between 8 and 128 characters")
	}
	now := s.now()
	grant, err := s.activeGrant(ctx, actor, now)
	if err != nil {
		s.recordExportDenial(ctx, actor, "", err)
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	format := input.Format
	if format == "" {
		format = contract.ExportFormatStrictRedactedZip
	}
	if format != contract.ExportFormatStrictRedactedZip {
		// AES is never delivered through MCP. It is refused before a job exists so there is no
		// window in which a caller could poll a package that must never be produced.
		return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
			app.ExportReasonFormatNotSupported,
			fmt.Errorf("MCP delivers only %s", contract.ExportFormatStrictRedactedZip))
	}
	categories, err := s.requestedCategories(input.Categories, grant)
	if err != nil {
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	task, err := s.tasks.GetTask(ctx, input.TaskID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
				app.ExportReasonTaskNotFound, err)
		}
		return app.IdempotentResult[app.ExportJob]{}, fmt.Errorf("read export task: %w", err)
	}
	if len(task.Targets) == 0 {
		return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
			app.ExportReasonScopeNotCovered, errors.New("the task has no target scope"))
	}
	for _, target := range task.Targets {
		if !s.coverage.scopesCover(ctx, grant.Scope, []domain.ResourceScope{target}) {
			s.recordExportDenial(ctx, actor, grant.ID, app.NewExportFailure(
				app.ExportReasonScopeNotCovered,
				fmt.Errorf("task target %s:%s is outside the preauthorization", target.Type, target.ID)))
			return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
				app.ExportReasonScopeNotCovered,
				fmt.Errorf("task target %s:%s is outside the preauthorization", target.Type, target.ID))
		}
		if !s.coverage.scopesCover(ctx, actor.Scopes, []domain.ResourceScope{target}) {
			s.recordExportDenial(ctx, actor, grant.ID, app.NewExportFailure(
				app.ExportReasonScopeNotCovered,
				fmt.Errorf("task target %s:%s is outside the caller's current scope", target.Type, target.ID)))
			return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
				app.ExportReasonScopeNotCovered,
				fmt.Errorf("task target %s:%s is outside the caller's current scope", target.Type, target.ID))
		}
	}

	idempotencyKey := exportIdempotencyKey(actor, input.IdempotencyKey)
	if idempotencyKey != "" {
		if existing, found := s.jobByIdempotency(idempotencyKey); found {
			return app.IdempotentResult[app.ExportJob]{
				Value:    s.exportView(existing),
				Replayed: true,
			}, nil
		}
	}

	id, err := s.newID()
	if err != nil {
		return app.IdempotentResult[app.ExportJob]{}, fmt.Errorf("generate export id: %w", err)
	}
	export, err := domain.NewExport(id, contract.ExportFormatStrictRedactedZip,
		task.Targets, now, actor.Principal, now)
	if err != nil {
		return app.IdempotentResult[app.ExportJob]{}, app.NewAuthError(
			app.AuthCodeValidationFailed, err.Error())
	}
	export.ExpiresAt = now.Add(s.retention)
	if err := export.ApplyTrigger("admitted", now); err != nil {
		return app.IdempotentResult[app.ExportJob]{}, fmt.Errorf("admit export: %w", err)
	}
	var agentID *domain.AgentIdentityID
	if actor.Principal.IsAgent() {
		agent := actor.Principal.ID
		agentID = &agent
	}
	export.CreatedByAgentID = agentID
	job := &jobState{
		id:       export.ID,
		grantID:  grant.ID,
		taskID:   task.ID,
		export:   export,
		actor:    actor,
		grant:    grant,
		category: categories,
		stage:    "queued",
	}
	s.mu.Lock()
	s.jobs[job.id] = job
	if idempotencyKey != "" {
		s.idempotency[idempotencyKey] = job.id
	}
	s.mu.Unlock()

	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportStarted,
		contract.AuditOutcomeSuccess, export.Scope, map[string]any{
			"export_id":           export.ID,
			"task_id":             task.ID,
			"preauthorization_id": grant.ID,
			"format":              string(export.Format),
			"categories":          categoryStrings(categories),
			"scope":               scopesString(export.Scope),
		}); err != nil {
		s.failJob(job, err)
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	go s.runJob(job)
	return app.IdempotentResult[app.ExportJob]{Value: s.exportView(job)}, nil
}

// GetExport returns current progress or the terminal result.
func (s *Service) GetExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (app.ExportJob, error) {
	job, err := s.job(id)
	if err != nil {
		return app.ExportJob{}, err
	}
	if err := s.authorizeRead(ctx, actor, job); err != nil {
		return app.ExportJob{}, err
	}
	return s.exportView(job), nil
}

// CancelExport requests a cooperative stop.
func (s *Service) CancelExport(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (app.ExportJob, error) {
	job, err := s.job(id)
	if err != nil {
		return app.ExportJob{}, err
	}
	if err := s.authorizeRead(ctx, actor, job); err != nil {
		return app.ExportJob{}, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "mcp_cancel"
	}
	if len(reason) > 128 {
		return app.ExportJob{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the cancellation reason exceeds 128 characters")
	}
	if err := s.cancelJob(job, reason); err != nil {
		return app.ExportJob{}, err
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportCancelled,
		contract.AuditOutcomeSuccess, job.export.Scope, map[string]any{
			"export_id": job.id,
			"reason":    reason,
		}); err != nil {
		return app.ExportJob{}, err
	}
	return s.exportView(job), nil
}

// OpenExport re-authorizes and returns a verified package.
func (s *Service) OpenExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (app.ExportArtifact, error) {
	job, err := s.job(id)
	if err != nil {
		return app.ExportArtifact{}, err
	}
	if err := s.authorizeDownload(ctx, actor, job); err != nil {
		return app.ExportArtifact{}, err
	}
	job.mu.Lock()
	status := job.export.Status()
	job.mu.Unlock()
	switch status {
	case contract.ExportStatusReady:
	case contract.ExportStatusExpired:
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonExportExpired,
			errors.New("the export package passed its retention window"))
	case contract.ExportStatusFailed:
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export failed and produced no package"))
	case contract.ExportStatusCancelled:
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export was cancelled and produced no package"))
	default:
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export is still being prepared"))
	}
	artifact, path, sidecarPath, ok := job.artifactSnapshot()
	if !ok || path == "" {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export has no package"))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonIntegrity,
			fmt.Errorf("read export package: %w", err))
	}
	if int64(len(data)) != artifact.SizeBytes || digestHex(data) != artifact.SHA256 {
		job.fail(app.ExportReasonIntegrity)
		s.recordExportFailure(ctx, actor, job.id, app.ExportReasonIntegrity)
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonIntegrity,
			errors.New("the packaged bytes do not match the recorded digest"))
	}
	sidecar, err := os.ReadFile(sidecarPath)
	if err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonIntegrity,
			fmt.Errorf("read export sidecar: %w", err))
	}
	expectedSidecar := evidencepkg.SidecarText(artifact.ArchiveName, artifact.SHA256)
	if !bytes.Equal(sidecar, expectedSidecar) {
		job.fail(app.ExportReasonIntegrity)
		s.recordExportFailure(ctx, actor, job.id, app.ExportReasonIntegrity)
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonIntegrity,
			errors.New("the sidecar does not match the complete-file digest"))
	}
	now := s.now()
	job.mu.Lock()
	job.export.DownloadCount++
	job.export.LastDownloadedAt = &now
	job.mu.Unlock()
	artifact.Data = data
	artifact.Sidecar = sidecar
	if artifact.SizeBytes <= s.threshold {
		artifact.Delivery = string(app.ExportDeliveryResource)
	} else {
		artifact.Delivery = string(app.ExportDeliveryHTTPS)
	}
	artifact.DownloadURL = s.downloadURL(job.id)
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportDownloaded,
		contract.AuditOutcomeSuccess, job.export.Scope, map[string]any{
			"export_id":         job.id,
			"created_agent_id":  job.createdAgentID(),
			"download_agent_id": actualAgentID(actor),
			"format":            string(job.export.Format),
			"sha256":            artifact.SHA256,
			"size_bytes":        artifact.SizeBytes,
			"redaction_profile": string(artifact.RedactionProfile),
			"result":            "delivered",
			"delivery":          artifact.Delivery,
		}); err != nil {
		return app.ExportArtifact{}, err
	}
	return artifact, nil
}

// requireAdministrator checks the Owner/Admin grant-management rule.
//
// A custom role that happens to hold evidence.export is not enough: the baseline names Owner and
// Admin as the only roles that may configure an Agent's preauthorization. The role is read from
// the authenticated actor, never from the request.
func (s *Service) requireAdministrator(actor app.Actor) error {
	if actor.Principal.Kind != contract.PrincipalKindUser ||
		(actor.Role != domain.RoleOwner && actor.Role != domain.RoleAdmin) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"only an Owner or Admin may configure export preauthorizations")
	}
	if !actor.Can(domain.PermissionEvidenceExport) {
		return app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot export evidence")
	}
	return nil
}

// requireExportPermission checks the caller may start an export at all.
func (s *Service) requireExportPermission(actor app.Actor) error {
	if actor.Principal.ID == "" {
		return app.NewAuthError(app.AuthCodeUnauthenticated, "authentication is required")
	}
	if !actor.Can(domain.PermissionEvidenceExport) {
		return app.NewExportFailure(app.ExportReasonPreauthorizationRequired,
			errors.New("the caller does not hold evidence.export"))
	}
	if actor.NodeScope().Empty() && !actor.HasInstanceScope() {
		return app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the caller has no resource scope"))
	}
	return nil
}

// refreshActor re-reads an Agent's current grants and scopes.
func (s *Service) refreshActor(ctx context.Context, actor app.Actor) (app.Actor, error) {
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agent, err := s.agents.GetAgentIdentity(ctx, actor.Principal.ID)
		if err != nil {
			return app.Actor{}, err
		}
		if !agent.IsActive() {
			return app.Actor{}, errors.New("the Agent identity is not active")
		}
		if actor.OwningUserID == nil || *actor.OwningUserID != agent.OwningUserID {
			return app.Actor{}, errors.New("the Agent owner does not match its identity")
		}
	}
	if s.resolve != nil {
		refreshed, err := s.resolve(ctx, actor)
		if err != nil {
			return app.Actor{}, err
		}
		if refreshed.Principal.ID != actor.Principal.ID ||
			refreshed.Principal.Kind != actor.Principal.Kind {
			return app.Actor{}, errors.New("the actor resolver returned a different principal")
		}
		actor = refreshed
	}
	return actor, nil
}

// activeGrant returns the grantee's active grant, distinguishing the effective refusal reason.
func (s *Service) activeGrant(ctx context.Context, actor app.Actor,
	now domain.Timestamp) (domain.ExportPreauthorization, error) {
	grant, err := s.grants.GetActivePreauthorization(ctx, actor.Principal.Kind,
		actor.Principal.ID, now)
	if err == nil {
		return grant, nil
	}
	if !errors.Is(err, persistence.ErrNotFound) {
		return domain.ExportPreauthorization{}, fmt.Errorf("read active export preauthorization: %w", err)
	}
	latest, latestErr := s.latestGrant(ctx, actor.Principal.Kind, actor.Principal.ID)
	if latestErr == nil {
		switch latest.StatusAt(now) {
		case domain.ExportPreauthorizationRevoked:
			return domain.ExportPreauthorization{}, app.NewExportFailure(
				app.ExportReasonPreauthorizationRevoked,
				errors.New("the export preauthorization was revoked"))
		case domain.ExportPreauthorizationExpired:
			return domain.ExportPreauthorization{}, app.NewExportFailure(
				app.ExportReasonPreauthorizationExpired,
				errors.New("the export preauthorization expired"))
		default:
			// Active would contradict GetActivePreauthorization; an unclassified state is
			// treated as no usable grant rather than guessed.
		}
	}
	return domain.ExportPreauthorization{}, app.NewExportFailure(
		app.ExportReasonPreauthorizationRequired,
		errors.New("no active export preauthorization exists for this caller"))
}

// latestGrant returns the newest grant for one grantee, regardless of status.
func (s *Service) latestGrant(ctx context.Context, kind domain.PrincipalKind,
	id string) (domain.ExportPreauthorization, error) {
	kindCopy := kind
	result, err := s.grants.ListPreauthorizations(ctx, persistence.ExportAuthorizationFilter{
		GranteeKind: &kindCopy,
		GranteeID:   id,
		Now:         s.now(),
	}, persistence.Page{Limit: 1})
	if err != nil {
		return domain.ExportPreauthorization{}, err
	}
	if len(result.Items) == 0 {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	return result.Items[0], nil
}

// requestedCategories narrows a request to the grant whitelist and always re-adds the core.
func (s *Service) requestedCategories(requested []domain.EvidenceKind,
	grant domain.ExportPreauthorization) ([]domain.EvidenceKind, error) {
	base := requested
	if len(base) == 0 {
		base = grant.Categories
	}
	categories, err := domain.NormalizeExportCategories(base)
	if err != nil {
		return nil, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	for _, category := range categories {
		if !grant.AllowsCategory(category) {
			return nil, app.NewExportFailure(app.ExportReasonCategoryNotAllowed,
				fmt.Errorf("evidence category %q is outside the preauthorization", category))
		}
	}
	return categories, nil
}

// grantExpiry resolves the named presets and a custom duration against the service clock.
func grantExpiry(now domain.Timestamp, expiresAt domain.Timestamp, days int) (domain.Timestamp, error) {
	if days < 0 {
		return domain.Timestamp{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a preauthorization validity must not be negative")
	}
	if !expiresAt.IsZero() && days > 0 {
		return domain.Timestamp{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"expires_at and validity_days are alternatives, not both")
	}
	if days == 0 && expiresAt.IsZero() {
		days = DefaultValidityDays
	}
	if days > 0 {
		if days < MinValidityDays || days > MaxValidityDays {
			return domain.Timestamp{}, app.NewAuthError(app.AuthCodeValidationFailed,
				fmt.Sprintf("validity_days must be between %d and %d", MinValidityDays, MaxValidityDays))
		}
		expiresAt = now.Add(time.Duration(days) * 24 * time.Hour)
	}
	if expiresAt.IsZero() || !expiresAt.After(now) {
		return domain.Timestamp{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the preauthorization must expire after it is created")
	}
	return expiresAt.UTC(), nil
}

// categoryStrings renders categories for an audit detail.
func categoryStrings(categories []domain.EvidenceKind) []string {
	out := make([]string, 0, len(categories))
	for _, category := range categories {
		out = append(out, string(category))
	}
	return out
}

// exportIdempotencyKey scopes a replayed request to one principal.
func exportIdempotencyKey(actor app.Actor, key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	return string(actor.Principal.Kind) + ":" + actor.Principal.ID + ":" + key
}

// job looks up one export by id.
func (s *Service) job(id domain.ExportID) (*jobState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return nil, app.NewExportFailure(app.ExportReasonExportNotFound,
			errors.New("the export was not found"))
	}
	return job, nil
}

// jobByIdempotency returns an existing job for a replay key.
func (s *Service) jobByIdempotency(key string) (*jobState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.idempotency[key]
	if !ok {
		return nil, false
	}
	job, ok := s.jobs[id]
	return job, ok
}

// exportView projects one job for an adapter.
func (s *Service) exportView(job *jobState) app.ExportJob {
	view := job.snapshot(s.threshold)
	if view.Status != contract.ExportStatusReady {
		view.Delivery = ""
		view.DownloadURL = ""
		return view
	}
	view.DownloadURL = s.downloadURL(job.id)
	return view
}

// authorizeRead checks the caller may observe an export in this process.
func (s *Service) authorizeRead(ctx context.Context, actor app.Actor, job *jobState) error {
	refreshed, err := s.refreshActor(ctx, actor)
	if err != nil {
		return app.NewExportFailure(app.ExportReasonExportNotFound, err)
	}
	if !actorSharesGrant(refreshed, job.grant) || !refreshed.Can(domain.PermissionEvidenceExport) {
		return app.NewExportFailure(app.ExportReasonExportNotFound,
			errors.New("the export is not visible to this caller"))
	}
	if !s.coverage.scopesCover(ctx, refreshed.Scopes, job.export.Scope) {
		return app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the export scope is outside the caller's current scope"))
	}
	return nil
}

// authorizeDownload re-checks the active grant and every resource permission.
func (s *Service) authorizeDownload(ctx context.Context, actor app.Actor, job *jobState) error {
	refreshed, err := s.refreshActor(ctx, actor)
	if err != nil {
		return app.NewExportFailure(app.ExportReasonPreauthorizationRequired, err)
	}
	if !actorSharesGrant(refreshed, job.grant) || !refreshed.Can(domain.PermissionEvidenceExport) {
		return app.NewExportFailure(app.ExportReasonExportNotFound,
			errors.New("the export is not visible to this caller"))
	}
	if !s.coverage.scopesCover(ctx, refreshed.Scopes, job.export.Scope) {
		return app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the export scope is outside the caller's current scope"))
	}
	grant, err := s.grants.GetPreauthorization(ctx, job.grantID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.NewExportFailure(app.ExportReasonPreauthorizationRequired, err)
		}
		return fmt.Errorf("read download preauthorization: %w", err)
	}
	switch grant.StatusAt(s.now()) {
	case domain.ExportPreauthorizationActive:
		return nil
	case domain.ExportPreauthorizationRevoked:
		return app.NewExportFailure(app.ExportReasonPreauthorizationRevoked,
			errors.New("the export preauthorization was revoked"))
	default:
		return app.NewExportFailure(app.ExportReasonPreauthorizationExpired,
			errors.New("the export preauthorization expired"))
	}
}

// actorSharesGrant reports whether the actor is the grantee, its owning user, or another Agent of
// that user. Same-user Agents share a package, but every one of them still passes the scope check.
func actorSharesGrant(actor app.Actor, grant domain.ExportPreauthorization) bool {
	if actor.Principal.Kind == grant.GranteeKind && actor.Principal.ID == grant.GranteeID {
		return true
	}
	if grant.OwningUserID == nil {
		return false
	}
	if actor.Principal.Kind == contract.PrincipalKindUser &&
		actor.Principal.ID == string(*grant.OwningUserID) {
		return true
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent && actor.OwningUserID != nil &&
		*actor.OwningUserID == *grant.OwningUserID {
		return true
	}
	return false
}

// runJob executes one export asynchronously.
func (s *Service) runJob(job *jobState) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	job.setCancel(cancel)
	if job.isCancelRequested() {
		s.cancelJob(job, job.cancellationReason())
		return
	}
	if err := s.transition(job, "scheduling_started", "preparing", 5); err != nil {
		s.failJob(job, err)
		return
	}
	refreshed, err := s.checkJobAuthorization(ctx, job)
	if err != nil {
		s.failJob(job, err)
		return
	}
	job.actor = refreshed
	artifact, err := s.packager.Build(ctx, BuildSpec{
		JobID:      job.id,
		Actor:      refreshed,
		TaskID:     job.taskID,
		Scope:      append([]domain.ResourceScope(nil), job.export.Scope...),
		Categories: append([]domain.EvidenceKind(nil), job.category...),
	}, func(percent int, stage string) error {
		if job.isCancelRequested() {
			return app.NewExportFailure(app.ExportReasonCancelled, context.Canceled)
		}
		if _, err := s.checkJobAuthorization(ctx, job); err != nil {
			return err
		}
		job.setProgress(float64(percent), stage)
		return nil
	})
	if err != nil {
		s.failJob(job, err)
		return
	}
	if job.isCancelRequested() {
		s.cancelJob(job, job.cancellationReason())
		return
	}
	if err := s.transition(job, "snapshot_frozen", "packaging", 95); err != nil {
		s.failJob(job, err)
		return
	}
	path, sidecarPath, err := s.storeArtifact(job.id, artifact)
	if err != nil {
		s.failJob(job, err)
		return
	}
	job.setArtifact(artifact, path, sidecarPath)
	if err := s.transition(job, "package_sealed", "ready", 100); err != nil {
		s.failJob(job, err)
		return
	}
	_ = s.recordEvent(ctx, job.actor, domain.AuditActionEvidenceExportCompleted,
		contract.AuditOutcomeSuccess, job.export.Scope, map[string]any{
			"export_id":         job.id,
			"task_id":           job.taskID,
			"created_agent_id":  job.createdAgentID(),
			"format":            string(job.export.Format),
			"sha256":            artifact.SHA256,
			"size_bytes":        artifact.SizeBytes,
			"redaction_profile": string(artifact.RedactionProfile),
			"result":            "ready",
		})
}

// checkJobAuthorization re-reads the actor and the grant before a packaging checkpoint.
func (s *Service) checkJobAuthorization(ctx context.Context,
	job *jobState) (app.Actor, error) {
	refreshed, err := s.refreshActor(ctx, job.actor)
	if err != nil {
		return app.Actor{}, app.NewExportFailure(app.ExportReasonPreauthorizationRequired, err)
	}
	grant, err := s.grants.GetPreauthorization(ctx, job.grantID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.Actor{}, app.NewExportFailure(app.ExportReasonPreauthorizationRequired, err)
		}
		return app.Actor{}, fmt.Errorf("read export preauthorization: %w", err)
	}
	switch grant.StatusAt(s.now()) {
	case domain.ExportPreauthorizationRevoked:
		return app.Actor{}, app.NewExportFailure(app.ExportReasonPreauthorizationRevoked,
			errors.New("the export preauthorization was revoked"))
	case domain.ExportPreauthorizationExpired:
		return app.Actor{}, app.NewExportFailure(app.ExportReasonPreauthorizationExpired,
			errors.New("the export preauthorization expired"))
	default:
		// Active is the only state that continues; an unclassified value fails closed below.
	}
	if !refreshed.Can(domain.PermissionEvidenceExport) {
		return app.Actor{}, app.NewExportFailure(app.ExportReasonPreauthorizationRequired,
			errors.New("the caller no longer holds evidence.export"))
	}
	if !s.coverage.scopesCover(ctx, refreshed.Scopes, job.export.Scope) {
		return app.Actor{}, app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the export scope is outside the caller's current scope"))
	}
	return refreshed, nil
}

// transition applies one documented export trigger and records the checkpoint.
func (s *Service) transition(job *jobState, trigger, stage string, progress float64) error {
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.isTerminalLocked() {
		return app.NewExportFailure(app.ExportReasonExportNotCancellable,
			errors.New("the export is already terminal"))
	}
	if err := job.export.ApplyTrigger(trigger, s.now()); err != nil {
		return fmt.Errorf("advance export %s: %w", job.id, err)
	}
	if progress >= job.progress {
		job.progress = progress
	}
	if stage != "" {
		job.stage = stage
	}
	return nil
}

// isTerminalLocked reports whether the export reached a terminal state. The caller holds job.mu.
func (j *jobState) isTerminalLocked() bool {
	return j.export.Status() == contract.ExportStatusReady || j.export.IsTerminal()
}

// failJob records a terminal failure at the correct lifecycle edge.
func (s *Service) failJob(job *jobState, err error) {
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok {
		reason = app.ExportReasonInternal
	}
	if reason == app.ExportReasonCancelled || job.isCancelRequested() {
		_ = s.cancelJob(job, job.cancellationReason())
		return
	}
	job.fail(reason)
	job.mu.Lock()
	status := job.export.Status()
	job.mu.Unlock()
	var trigger string
	switch status {
	case contract.ExportStatusRequested:
		trigger = "core_evidence_incomplete"
	case contract.ExportStatusQueued:
		// A queued export has no direct failed edge; start it, then fail at the snapshot edge.
		if transitionErr := s.transition(job, "scheduling_started", "preparing", job.progress); transitionErr != nil {
			s.logger.Warn("export failure transition rejected",
				slog.String("export_id", string(job.id)), slog.String("error", transitionErr.Error()))
		}
		trigger = "snapshot_failed"
	case contract.ExportStatusPreparing:
		trigger = "snapshot_failed"
	case contract.ExportStatusPackaging:
		trigger = "packaging_failed"
	default:
		return
	}
	if err := s.transition(job, trigger, "failed", job.progress); err != nil {
		s.logger.Warn("export failure transition rejected",
			slog.String("export_id", string(job.id)), slog.String("error", err.Error()))
	}
	s.recordExportFailure(context.Background(), job.actor, job.id, reason)
}

// cancelJob applies the cooperative cancellation edge.
func (s *Service) cancelJob(job *jobState, reason string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "mcp_cancel"
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.isTerminalLocked() && job.export.Status() != contract.ExportStatusCancelled {
		return app.NewExportFailure(app.ExportReasonExportNotCancellable,
			errors.New("the export already reached a terminal state"))
	}
	if job.export.Status() == contract.ExportStatusCancelled {
		return nil
	}
	job.cancelRequested = true
	job.cancelReason = reason
	if job.cancel != nil {
		job.cancel()
	}
	var trigger string
	switch job.export.Status() {
	case contract.ExportStatusRequested, contract.ExportStatusQueued:
		trigger = "cancelled_before_start"
	case contract.ExportStatusPreparing, contract.ExportStatusPackaging:
		trigger = "cancelled_at_checkpoint"
	default:
		return app.NewExportFailure(app.ExportReasonExportNotCancellable,
			errors.New("the export cannot be cancelled in its current state"))
	}
	if err := job.export.ApplyTrigger(trigger, s.now()); err != nil {
		return fmt.Errorf("cancel export %s: %w", job.id, err)
	}
	job.failure = app.ExportReasonCancelled
	job.stage = "cancelled"
	return nil
}

// storeArtifact writes the package and sidecar with private permissions.
func (s *Service) storeArtifact(id domain.ExportID,
	artifact app.ExportArtifact) (string, string, error) {
	path := filepath.Join(s.workDir, string(id)+".zip")
	if err := writePrivateFile(path, artifact.Data); err != nil {
		return "", "", app.NewExportFailure(app.ExportReasonInternal, err)
	}
	sidecarPath := path + ".sha256"
	if err := writePrivateFile(sidecarPath, artifact.Sidecar); err != nil {
		_ = os.Remove(path)
		return "", "", app.NewExportFailure(app.ExportReasonInternal, err)
	}
	return path, sidecarPath, nil
}

// writePrivateFile writes one file with 0600 permissions.
func writePrivateFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open export file: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write export file: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("protect export file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close export file: %w", err)
	}
	return nil
}

// downloadURL builds the authenticated HTTPS link. Issue #47 mounts the route; this method only
// publishes the stable path, so the MCP surface never serves a static directory.
func (s *Service) downloadURL(id domain.ExportID) string {
	path := "/api/v1/evidence/exports/" + url.PathEscape(string(id)) + "/download"
	if s.publicOrigin == "" {
		return path
	}
	return s.publicOrigin + path
}

// digestHex renders the lowercase hex SHA-256 of a payload.
func digestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// createdAgentID returns the Agent that created the job, or an empty string.
func (j *jobState) createdAgentID() string {
	if j.export.CreatedByAgentID == nil {
		return ""
	}
	return string(*j.export.CreatedByAgentID)
}

// actualAgentID returns the Agent that made the current call, or an empty string.
func actualAgentID(actor app.Actor) string {
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		return actor.Principal.ID
	}
	return ""
}

// recordDenial writes a redacted authz.denied event.
func (s *Service) recordDenial(ctx context.Context, actor app.Actor, reason string) {
	if s.denials == nil {
		return
	}
	if err := s.denials.RecordDenial(ctx, actor, nil, reason); err != nil {
		s.logger.Warn("export denial audit failed", slog.String("reason", reason),
			slog.String("error", err.Error()))
	}
}

// recordExportDenial records both the stable failure and the denial audit.
func (s *Service) recordExportDenial(ctx context.Context, actor app.Actor, grantID string, err error) {
	reason, _ := app.ExportFailureReasonOf(err)
	if reason == "" {
		reason = app.ExportReasonInternal
	}
	s.recordDenial(ctx, actor, string(reason))
	_ = s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportDenied,
		contract.AuditOutcomeDenied, nil, map[string]any{
			"preauthorization_id": grantID,
			"reason":              string(reason),
		})
}

// recordExportFailure audits a terminal failure.
func (s *Service) recordExportFailure(ctx context.Context, actor app.Actor,
	id domain.ExportID, reason app.ExportFailureReason) {
	_ = s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportFailed,
		contract.AuditOutcomeFailure, nil, map[string]any{
			"export_id": id,
			"reason":    string(reason),
			"result":    "failed",
		})
}

// recordEvent appends one audit event through the shared audit service.
func (s *Service) recordEvent(ctx context.Context, actor app.Actor, action string,
	outcome domain.AuditOutcome, targets []domain.ResourceScope, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate export audit event id: %w", err)
	}
	now := s.now()
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportInternal
	}
	auditActor := domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agent := domain.AgentIdentityID(actor.Principal.ID)
		auditActor.AgentID = &agent
	}
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     outcome,
		Actor:       auditActor,
		Target:      append([]domain.ResourceScope(nil), targets...),
		Transport:   transport,
		Sensitivity: contract.SensitivityInternal,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: detail,
	}
	if _, err := s.auditor.Record(ctx, event); err != nil {
		return fmt.Errorf("append export audit event %s: %w", action, err)
	}
	return nil
}
