// Package mcpexport implements the MCP evidence-export surface of Issue #48.
//
// The package owns the preauthorization policy, the MCP projection and the delivery boundary.
// Durable jobs, quota, temporary storage and cleanup are delegated to Issue #47's
// app.ExportJobService: the adapter never keeps a second job store, so a restart loses no accepted
// export and the same quotas apply to Web and MCP callers.
//
// The adapter always starts a strict-redacted ordinary ZIP. The AES-256 format and its one-time
// passphrase never enter an MCP tool result. A package is delivered as an MCP resource blob with a
// bounded size; a package larger than the configured bound is refused with quota_exceeded rather
// than publishing a URL that no handler serves.
package mcpexport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/evidencepkg"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// DefaultResourceThreshold is the largest package the MCP resource path returns.
const DefaultResourceThreshold int64 = 5 * 1024 * 1024

// DefaultValidityDays is the preauthorization validity when a caller names none.
const DefaultValidityDays = 90

// MaxValidityDays bounds a custom preauthorization duration at ten years.
const MaxValidityDays = 3650

// MinValidityDays is one day. Zero is not a grant duration.
const MinValidityDays = 1

// DefaultExpiryReminderWindow is how long before a preauthorization expires its Owner/Admin
// reminder may be emitted.
const DefaultExpiryReminderWindow = 7 * 24 * time.Hour

// GrantStore supplies the same grant database for reads and transactional changes.
type GrantStore interface {
	ExportAuthorizations() persistence.ExportAuthorizationRepository
	WriteTx(context.Context, func(context.Context, persistence.Repositories) error) error
}

// Auditor supports standalone events and events bound to the grant writer.
type Auditor interface {
	Record(context.Context, domain.AuditEvent) (domain.AuditEvent, error)
	RecordTx(context.Context, persistence.Repositories, domain.AuditEvent) (domain.AuditEvent, error)
}

// Config wires the export service.
type Config struct {
	// Jobs is Issue #47's durable export-job service. It is required: the MCP adapter never
	// keeps a parallel job store, so restart, quota, cleanup and Range semantics stay in one place.
	Jobs app.ExportJobService
	// Snapshots is the #44 snapshot source. It is required because every export is bound to a
	// frozen snapshot.
	Snapshots app.EvidenceSnapshotService
	// Tasks reads the task whose targets the snapshot must cover.
	Tasks TaskReader
	// Logs is the #19 bounded log reader. When wired, a snapshot log-fragment reference is
	// expanded into a redacted log document before packaging; when nil the reference remains
	// metadata only.
	Logs LogReader
	// Attachments optionally supplies additional attachment bytes for the snapshot. The MCP start
	// input can also carry inline attachments, so a deployment with no attachment store can leave
	// this nil.
	Attachments AttachmentSource
	// Agents, Users, Nodes and NodeGroups validate grants and resolve scope coverage.
	Agents     AgentReader
	Users      UserReader
	Nodes      NodeReader
	NodeGroups NodeGroupReader
	// Grants persists preauthorizations.
	Grants GrantStore
	// Auditor records grant, job and download events.
	Auditor Auditor
	// Denials records authz.denied events for refused starts and downloads.
	Denials app.DenialRecorder
	// ExpiryNotifier is the #15 notification seam for the pre-expiry reminder. When nil, a due
	// reminder is counted and logged but no notification or marker is written.
	ExpiryNotifier app.ExportPreauthorizationExpiryNotifier
	// ReminderWindow is how long before expiry the reminder may be emitted. Zero uses
	// DefaultExpiryReminderWindow.
	ReminderWindow time.Duration
	// Clock supplies instants. Nil uses UTC system time.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// ResourceThreshold is the largest ZIP returned through the MCP resource. Zero uses 5 MiB.
	ResourceThreshold int64
	// ResolveActor re-reads an Agent's current permissions and scopes at each checkpoint.
	ResolveActor func(ctx context.Context, actor app.Actor) (app.Actor, error)
	// Logger receives operational lines without evidence content.
	Logger *slog.Logger
}

// Service implements app.EvidenceExportService.
type Service struct {
	jobs           app.ExportJobService
	snapshots      app.EvidenceSnapshotService
	taskReader     TaskReader
	logs           LogReader
	attachments    AttachmentSource
	agents         AgentReader
	users          UserReader
	nodes          NodeReader
	groups         NodeGroupReader
	grants         GrantStore
	auditor        Auditor
	denials        app.DenialRecorder
	expiryNotify   app.ExportPreauthorizationExpiryNotifier
	reminderWindow time.Duration
	clock          domain.Clock
	newID          func() (string, error)
	threshold      int64
	resolve        func(ctx context.Context, actor app.Actor) (app.Actor, error)
	logger         *slog.Logger
	coverage       scopeCoverage
}

var _ app.EvidenceExportService = (*Service)(nil)

// New validates and builds the export service.
func New(config Config) (*Service, error) {
	switch {
	case config.Jobs == nil:
		return nil, errors.New("mcpexport: a durable export-job service is required")
	case config.Snapshots == nil:
		return nil, errors.New("mcpexport: an evidence snapshot service is required")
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
	case config.Grants == nil || config.Grants.ExportAuthorizations() == nil:
		return nil, errors.New("mcpexport: a preauthorization repository is required")
	case config.Auditor == nil:
		return nil, errors.New("mcpexport: an audit service is required")
	case config.ReminderWindow < 0:
		return nil, errors.New("mcpexport: the reminder window must not be negative")
	}
	reminderWindow := config.ReminderWindow
	if reminderWindow == 0 {
		reminderWindow = DefaultExpiryReminderWindow
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	newID := config.NewID
	if newID == nil {
		newID = idgen.UUID
	}
	threshold := config.ResourceThreshold
	if threshold <= 0 {
		threshold = DefaultResourceThreshold
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	service := &Service{
		jobs:           config.Jobs,
		snapshots:      config.Snapshots,
		taskReader:     config.Tasks,
		logs:           config.Logs,
		attachments:    config.Attachments,
		agents:         config.Agents,
		users:          config.Users,
		nodes:          config.Nodes,
		groups:         config.NodeGroups,
		grants:         config.Grants,
		auditor:        config.Auditor,
		denials:        config.Denials,
		expiryNotify:   config.ExpiryNotifier,
		reminderWindow: reminderWindow,
		clock:          clock,
		newID:          newID,
		threshold:      threshold,
		resolve:        config.ResolveActor,
		logger:         logger,
	}
	service.coverage = scopeCoverage{nodes: config.Nodes, groups: config.NodeGroups}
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
	if strings.TrimSpace(input.AgentID) == "" {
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
	if strings.TrimSpace(agent.OwningUserID) == "" {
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
		return domain.ExportPreauthorization{}, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	grant.AllowUnscanned = input.AllowUnscanned
	err = s.grants.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.ExportAuthorizations().CreatePreauthorization(ctx, *grant); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				return app.NewAuthError(app.AuthCodeConflict, "the export preauthorization already exists")
			}
			return fmt.Errorf("store export preauthorization: %w", err)
		}
		return s.recordGrantEvent(ctx, repos, actor, domain.AuditActionEvidenceExportPreauthorized, *grant,
			map[string]any{
				"owning_user_id": agent.OwningUserID,
				"expires_at":     grant.ExpiresAt.UTC().Format(time.RFC3339),
				"categories":     categoryStrings(grant.Categories),
				"format":         string(grant.Format),
				"scope":          scopesString(grant.Scope),
			})
	})
	if err != nil {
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
		GranteeID: strings.TrimSpace(filter.AgentID),
		Now:       s.now(),
	}
	if storeFilter.GranteeID != "" {
		kind := contract.PrincipalKindAgent
		storeFilter.GranteeKind = &kind
	}
	if filter.Status != nil {
		storeFilter.Status = filter.Status
	}
	result, err := s.grants.ExportAuthorizations().ListPreauthorizations(ctx, storeFilter, persistence.Page{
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
	grant, err := s.grants.ExportAuthorizations().GetPreauthorization(ctx, strings.TrimSpace(id))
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
	var revoked domain.ExportPreauthorization
	err = s.grants.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		updated, err := repos.ExportAuthorizations().RevokePreauthorization(ctx, grant.ID, s.now(), actor.Principal, reason)
		if err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				return app.NewAuthError(app.AuthCodeConflict, "the export preauthorization is already revoked")
			}
			if errors.Is(err, persistence.ErrInvalidRecord) {
				return app.NewAuthError(app.AuthCodeValidationFailed, "the export preauthorization revocation is invalid")
			}
			return fmt.Errorf("revoke export preauthorization: %w", err)
		}
		revoked = updated
		return s.recordGrantEvent(ctx, repos, actor, domain.AuditActionEvidenceExportPreauthorizationRevoked, updated,
			map[string]any{
				"reason":     updated.RevokeReason,
				"revoked_at": updated.RevokedAt.UTC().Format(time.RFC3339),
			})
	})
	if err != nil {
		return domain.ExportPreauthorization{}, err
	}
	return revoked, nil
}

// SweepPreauthorizationReminders sends one Owner/Admin reminder for every active grant inside
// the reminder window. The marker is written only after the notification port accepts the
// message, so a temporary notifier outage is retried on the next sweep; a second pass after the
// marker is set does nothing. The reminder never extends, revokes or otherwise changes the grant.
func (s *Service) SweepPreauthorizationReminders(ctx context.Context,
	now domain.Timestamp) (app.ExportPreauthorizationReminderReport, error) {
	var report app.ExportPreauthorizationReminderReport
	if now.IsZero() {
		now = s.now()
	}
	now = now.UTC()
	before := now.Add(s.reminderWindow)
	due, err := s.grants.ExportAuthorizations().ListPreauthorizationsDueForExpiryReminder(ctx, now, before, 100)
	if err != nil {
		return report, fmt.Errorf("list export preauthorizations due for reminder: %w", err)
	}
	report.Due = len(due)
	if len(due) == 0 {
		return report, nil
	}
	if s.expiryNotify == nil {
		s.logger.Warn("export preauthorization reminder is due but no notification pipeline is configured",
			slog.Int("preauthorizations", len(due)))
		return report, nil
	}
	for _, grant := range due {
		if !grant.ActiveAt(now) || !grant.ExpiresAt.After(now) ||
			grant.ExpiresAt.After(before) || grant.ExpiryRemindedAt != nil {
			continue
		}
		if err := s.expiryNotify.NotifyExportPreauthorizationExpiry(ctx, grant); err != nil {
			report.Failed++
			s.logger.Warn("export preauthorization expiry reminder failed",
				slog.String("preauthorization_id", grant.ID), slog.String("error", err.Error()))
			continue
		}
		if err := s.grants.ExportAuthorizations().MarkPreauthorizationReminded(ctx, grant.ID, grant.ExpiresAt, now); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				continue
			}
			report.Failed++
			s.logger.Warn("export preauthorization reminder marker could not be recorded",
				slog.String("preauthorization_id", grant.ID), slog.String("error", err.Error()))
			continue
		}
		grant.ExpiryRemindedAt = &now
		owner := ""
		if grant.OwningUserID != nil {
			owner = *grant.OwningUserID
		}
		if err := s.recordEvent(ctx, preauthorizationReminderActor(),
			domain.AuditActionEvidenceExportPreauthorizationExpiryReminded,
			contract.AuditOutcomeSuccess, grant.Scope, map[string]any{
				"preauthorization_id": grant.ID,
				"agent_id":            grant.GranteeID,
				"owning_user_id":      owner,
				"expires_at":          grant.ExpiresAt.UTC().Format(time.RFC3339),
				"reminded_at":         now.UTC().Format(time.RFC3339),
			}); err != nil {
			report.Failed++
			s.logger.Warn("export preauthorization reminder audit failed",
				slog.String("preauthorization_id", grant.ID), slog.String("error", err.Error()))
			continue
		}
		report.Reminded++
	}
	return report, nil
}

// StartExport validates the MCP policy and enqueues Issue #47's durable job.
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
	if strings.TrimSpace(input.TaskID) == "" {
		return app.IdempotentResult[app.ExportJob]{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"a task id is required")
	}
	key := strings.TrimSpace(input.IdempotencyKey)
	if key != "" && (len(key) < 8 || len(key) > 128) {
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
		failure := app.NewExportFailure(app.ExportReasonFormatNotSupported,
			fmt.Errorf("MCP delivers only %s", contract.ExportFormatStrictRedactedZip))
		s.recordExportDenial(ctx, actor, grant.ID, failure)
		return app.IdempotentResult[app.ExportJob]{}, failure
	}
	categories, err := s.requestedCategories(input.Categories, grant)
	if err != nil {
		s.recordExportDenial(ctx, actor, grant.ID, err)
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	task, err := s.jobsTask(ctx, input.TaskID)
	if err != nil {
		s.recordExportDenial(ctx, actor, grant.ID, err)
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	for _, target := range task.Targets {
		if !s.coverage.scopesCover(ctx, grant.Scope, []domain.ResourceScope{target}) {
			failure := app.NewExportFailure(app.ExportReasonScopeNotCovered,
				fmt.Errorf("task target %s:%s is outside the preauthorization", target.Type, target.ID))
			s.recordExportDenial(ctx, actor, grant.ID, failure)
			return app.IdempotentResult[app.ExportJob]{}, failure
		}
		if !s.coverage.scopesCover(ctx, actor.Scopes, []domain.ResourceScope{target}) {
			failure := app.NewExportFailure(app.ExportReasonScopeNotCovered,
				fmt.Errorf("task target %s:%s is outside the caller's current scope", target.Type, target.ID))
			s.recordExportDenial(ctx, actor, grant.ID, failure)
			return app.IdempotentResult[app.ExportJob]{}, failure
		}
	}
	snapshot, err := s.snapshots.Collect(ctx, actor, app.EvidenceCollectRequest{
		TaskID:   task.ID,
		Scope:    append([]domain.ResourceScope(nil), task.Targets...),
		CutoffAt: now,
	})
	if err != nil {
		failure := mapCollectionError(err)
		s.recordExportDenial(ctx, actor, grant.ID, failure)
		return app.IdempotentResult[app.ExportJob]{}, failure
	}
	if snapshot.TaskID != task.ID {
		failure := app.NewExportFailure(app.ExportReasonRedactionIncomplete,
			fmt.Errorf("the snapshot names task %q but the export covers %q", snapshot.TaskID, task.ID))
		s.recordExportDenial(ctx, actor, grant.ID, failure)
		return app.IdempotentResult[app.ExportJob]{}, failure
	}
	if err := snapshot.Verify(); err != nil {
		failure := app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
		s.recordExportDenial(ctx, actor, grant.ID, failure)
		return app.IdempotentResult[app.ExportJob]{}, failure
	}
	documents, err := s.buildDocuments(ctx, actor, snapshot, categories)
	if err != nil {
		s.recordExportDenial(ctx, actor, grant.ID, err)
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	attachments, err := s.buildAttachments(ctx, actor, snapshot)
	if err != nil {
		s.recordExportDenial(ctx, actor, grant.ID, err)
		return app.IdempotentResult[app.ExportJob]{}, err
	}
	attachments = append(attachments, normalizeInlineAttachments(input.Attachments)...)
	if key == "" {
		key, err = s.newID()
		if err != nil {
			return app.IdempotentResult[app.ExportJob]{}, fmt.Errorf("generate export idempotency key: %w", err)
		}
	}
	result, err := s.jobs.Enqueue(ctx, actor, app.ExportRequest{
		SnapshotID:     snapshot.ID,
		Format:         contract.ExportFormatStrictRedactedZip,
		Profile:        contract.RedactionProfileStrict,
		AllowUnscanned: grant.AllowUnscanned,
		IdempotencyKey: key,
		Documents:      documents,
		Attachments:    attachments,
	})
	if err != nil {
		failure := mapDurableError(err)
		s.recordExportDenial(ctx, actor, grant.ID, failure)
		return app.IdempotentResult[app.ExportJob]{}, failure
	}
	return app.IdempotentResult[app.ExportJob]{
		Value:    s.exportJobView(result.Export, s.now()),
		Replayed: result.Replayed,
	}, nil
}

// GetExport returns one durable export after #47's own authorization.
func (s *Service) GetExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (app.ExportJob, error) {
	export, err := s.jobs.GetExport(ctx, actor, id)
	if err != nil {
		return app.ExportJob{}, mapDurableError(err)
	}
	return s.exportJobView(export, s.now()), nil
}

// CancelExport requests a cooperative stop through Issue #47.
func (s *Service) CancelExport(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (app.ExportJob, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "mcp_cancel"
	}
	if len(reason) > 128 {
		return app.ExportJob{}, app.NewAuthError(app.AuthCodeValidationFailed,
			"the cancellation reason exceeds 128 characters")
	}
	export, err := s.jobs.CancelExport(ctx, actor, id, reason)
	if err != nil {
		return app.ExportJob{}, mapDurableError(err)
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportCancelled,
		contract.AuditOutcomeSuccess, export.Scope, map[string]any{
			"export_id": export.ID,
			"reason":    reason,
		}); err != nil {
		return app.ExportJob{}, err
	}
	return s.exportJobView(export, s.now()), nil
}

// OpenExport re-authorizes, reads and verifies the strict ZIP with chunk-boundary revocation.
func (s *Service) OpenExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (app.ExportArtifact, error) {
	if err := s.requireExportPermission(actor); err != nil {
		s.recordDownloadDenial(ctx, actor, nil, err)
		return app.ExportArtifact{}, err
	}
	export, err := s.jobs.GetExport(ctx, actor, id)
	if err != nil {
		failure := mapDurableError(err)
		s.recordDownloadDenial(ctx, actor, nil, failure)
		return app.ExportArtifact{}, failure
	}
	now := s.now()
	if export.DeletedAt != nil {
		failure := app.NewExportFailure(app.ExportReasonExportNotFound,
			errors.New("the export artifact is no longer available"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	if export.ArtifactDeletedAt != nil {
		failure := app.NewExportFailure(app.ExportReasonExportExpired,
			errors.New("the export artifact was removed after its retention window"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	if export.Status() == contract.ExportStatusExpired ||
		((export.Status() == contract.ExportStatusReady || export.Status() == contract.ExportStatusHeld) &&
			!now.Before(export.ExpiresAt)) {
		failure := app.NewExportFailure(app.ExportReasonExportExpired,
			errors.New("the export package passed its retention window"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	switch export.Status() {
	case contract.ExportStatusReady, contract.ExportStatusHeld:
	case contract.ExportStatusFailed:
		failure := app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export failed and produced no package"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	case contract.ExportStatusCancelled:
		failure := app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export was cancelled and produced no package"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	default:
		failure := app.NewExportFailure(app.ExportReasonExportNotReady,
			errors.New("the export is still being prepared"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	if export.Integrity == nil {
		failure := app.NewExportFailure(app.ExportReasonIntegrity,
			errors.New("the export has no package integrity record"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	if err := s.authorizeExportDownload(ctx, actor, export); err != nil {
		s.denyDownload(ctx, actor, export, err)
		return app.ExportArtifact{}, err
	}
	if export.Integrity.SizeBytes > s.threshold {
		failure := app.NewExportFailure(app.ExportReasonQuotaExceeded,
			fmt.Errorf("the package is %d bytes and the MCP resource limit is %d", export.Integrity.SizeBytes, s.threshold))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	download, err := s.jobs.OpenDownload(ctx, actor, export.ID, app.ExportDownloadRequest{})
	if err != nil {
		failure := mapDownloadError(err)
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	defer func() { _ = download.Reader.Close() }()
	if download.ContentLength > s.threshold {
		failure := app.NewExportFailure(app.ExportReasonQuotaExceeded,
			fmt.Errorf("the package is %d bytes and the MCP resource limit is %d", download.ContentLength, s.threshold))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	capacity := int(download.ContentLength)
	if capacity < 0 {
		capacity = 0
	}
	buffer := bytes.NewBuffer(make([]byte, 0, capacity))
	chunk := make([]byte, 64*1024)
	for {
		now = s.now()
		if export.Status() == contract.ExportStatusExpired ||
			((export.Status() == contract.ExportStatusReady || export.Status() == contract.ExportStatusHeld) &&
				!now.Before(export.ExpiresAt)) {
			failure := app.NewExportFailure(app.ExportReasonExportExpired,
				errors.New("the export package passed its retention window"))
			s.denyDownload(ctx, actor, export, failure)
			return app.ExportArtifact{}, failure
		}
		if err := s.authorizeExportDownload(ctx, actor, export); err != nil {
			s.denyDownload(ctx, actor, export, err)
			return app.ExportArtifact{}, err
		}
		read, readErr := download.Reader.Read(chunk)
		if read > 0 {
			if int64(buffer.Len()+read) > s.threshold {
				failure := app.NewExportFailure(app.ExportReasonQuotaExceeded,
					errors.New("the package exceeds the MCP resource limit"))
				s.denyDownload(ctx, actor, export, failure)
				return app.ExportArtifact{}, failure
			}
			_, _ = buffer.Write(chunk[:read])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonInternal,
				fmt.Errorf("read export package: %w", readErr))
		}
	}
	data := buffer.Bytes()
	digest := download.SHA256
	if digest == "" {
		digest = digestHex(data)
	}
	if digestHex(data) != digest {
		failure := app.NewExportFailure(app.ExportReasonIntegrity,
			errors.New("the package bytes do not match the recorded digest"))
		s.denyDownload(ctx, actor, export, failure)
		return app.ExportArtifact{}, failure
	}
	name := download.FileName
	if name == "" {
		name = export.ID + ".zip"
	}
	if err := s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportDownloaded,
		contract.AuditOutcomeSuccess, export.Scope, map[string]any{
			"export_id":         export.ID,
			"created_agent_id":  createdAgentID(export),
			"download_agent_id": actualAgentID(actor),
			"format":            string(export.Format),
			"sha256":            digest,
			"size_bytes":        int64(len(data)),
			"redaction_profile": string(export.Redaction.Profile),
			"result":            "delivered",
			"delivery":          string(app.ExportDeliveryResource),
		}); err != nil {
		return app.ExportArtifact{}, err
	}
	return app.ExportArtifact{
		ExportID:         export.ID,
		SHA256:           digest,
		SizeBytes:        int64(len(data)),
		ArchiveName:      name,
		Sidecar:          evidencepkg.SidecarText(name, digest),
		Data:             data,
		Delivery:         string(app.ExportDeliveryResource),
		RedactionProfile: export.Redaction.Profile,
	}, nil
}

// jobsTask validates and reads the task the export covers.
func (s *Service) jobsTask(ctx context.Context, id domain.TaskID) (domain.Task, error) {
	task, err := s.taskReader.GetTask(ctx, id)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.Task{}, app.NewExportFailure(app.ExportReasonTaskNotFound, err)
		}
		return domain.Task{}, fmt.Errorf("read export task: %w", err)
	}
	if len(task.Targets) == 0 {
		return domain.Task{}, app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the task has no target scope"))
	}
	return task, nil
}

// requireAdministrator checks the Owner/Admin grant-management rule.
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
	grant, err := s.grants.ExportAuthorizations().GetActivePreauthorization(ctx, actor.Principal.Kind,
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
	result, err := s.grants.ExportAuthorizations().ListPreauthorizations(ctx, persistence.ExportAuthorizationFilter{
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
		actor.Principal.ID == *grant.OwningUserID {
		return true
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent && actor.OwningUserID != nil &&
		*actor.OwningUserID == *grant.OwningUserID {
		return true
	}
	return false
}

// authorizeExportDownload re-checks the active grant, ownership and every resource scope.
func (s *Service) authorizeExportDownload(ctx context.Context, actor app.Actor,
	export domain.Export) error {
	refreshed, err := s.refreshActor(ctx, actor)
	if err != nil {
		return app.NewExportFailure(app.ExportReasonPreauthorizationRequired, err)
	}
	grant, err := s.grantForExport(ctx, refreshed, export)
	if err != nil {
		return err
	}
	if !actorSharesGrant(refreshed, grant) || !refreshed.Can(domain.PermissionEvidenceExport) {
		return app.NewExportFailure(
			app.ExportReasonExportNotFound, errors.New("the export is not visible to this caller"))
	}
	if !s.coverage.scopesCover(ctx, refreshed.Scopes, export.Scope) {
		return app.NewExportFailure(
			app.ExportReasonScopeNotCovered,
			errors.New("the export scope is outside the caller's current scope"))
	}
	return nil
}

// grantForExport resolves the grant that authorized the export.
func (s *Service) grantForExport(ctx context.Context, actor app.Actor,
	export domain.Export) (domain.ExportPreauthorization, error) {
	now := s.now()
	kind := export.CreatedBy.Kind
	id := export.CreatedBy.ID
	if export.CreatedByAgentID != nil {
		kind = contract.PrincipalKindAgent
		id = *export.CreatedByAgentID
	}
	grant, err := s.grants.ExportAuthorizations().GetActivePreauthorization(ctx, kind, id, now)
	if err == nil {
		if !s.coverage.scopesCover(ctx, grant.Scope, export.Scope) {
			return domain.ExportPreauthorization{}, app.NewExportFailure(
				app.ExportReasonScopeNotCovered,
				errors.New("the export scope is outside the preauthorization"))
		}
		return grant, nil
	}
	if !errors.Is(err, persistence.ErrNotFound) {
		return domain.ExportPreauthorization{}, fmt.Errorf("read export preauthorization: %w", err)
	}
	latest, latestErr := s.latestGrant(ctx, kind, id)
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
		}
	}
	_ = actor
	return domain.ExportPreauthorization{}, app.NewExportFailure(
		app.ExportReasonPreauthorizationRequired,
		errors.New("no active export preauthorization exists for this export"))
}

// exportJobView projects Issue #47's durable row onto the MCP view.
func (s *Service) exportJobView(export domain.Export, now domain.Timestamp) app.ExportJob {
	status := export.Status()
	if export.DeletedAt != nil || export.ArtifactDeletedAt != nil {
		status = contract.ExportStatusExpired
	} else if (status == contract.ExportStatusReady || status == contract.ExportStatusHeld) &&
		!export.Hold.Active && !now.Before(export.ExpiresAt) {
		status = contract.ExportStatusExpired
	}
	view := app.ExportJob{
		ID:               export.ID,
		EvidenceTaskID:   taskIDValue(export.TaskID),
		Status:           status,
		Format:           export.Format,
		Scope:            append([]domain.ResourceScope(nil), export.Scope...),
		Categories:       nil,
		ProgressPercent:  float64(export.Progress),
		Stage:            exportStage(status),
		FailureReason:    mapFailureCode(export.FailureCode),
		CreatedAt:        export.CreatedAt,
		UpdatedAt:        exportUpdatedAt(&export),
		ExpiresAt:        export.ExpiresAt,
		CreatedBy:        export.CreatedBy,
		CreatedByAgentID: copyAgentID(export.CreatedByAgentID),
		DownloadCount:    export.DownloadCount,
		RedactionProfile: export.Redaction.Profile,
		Delivery:         "",
	}
	if status == contract.ExportStatusExpired && view.FailureReason == "" {
		view.FailureReason = app.ExportReasonExportExpired
	}
	if export.SnapshotID != nil {
		view.SnapshotID = *export.SnapshotID
	}
	if export.RedactionRunID != nil {
		view.RedactionRunID = *export.RedactionRunID
	}
	if status == contract.ExportStatusReady && export.Integrity != nil &&
		export.DeletedAt == nil && export.ArtifactDeletedAt == nil &&
		now.Before(export.ExpiresAt) {
		view.SHA256 = export.Integrity.SHA256
		view.SizeBytes = export.Integrity.SizeBytes
		view.ArchiveName = export.ID + ".zip"
		view.Sidecar = evidencepkg.SidecarText(view.ArchiveName, view.SHA256)
		if view.SizeBytes <= s.threshold {
			view.Delivery = string(app.ExportDeliveryResource)
		}
	}
	return view
}

// buildAttachments asks the optional attachment source for the snapshot's bytes.
func (s *Service) buildAttachments(ctx context.Context, actor app.Actor,
	snapshot domain.EvidenceSnapshot) ([]app.EvidenceAttachmentInput, error) {
	if s.attachments == nil {
		return nil, nil
	}
	attachments, err := s.attachments.Attachments(ctx, actor, snapshot)
	if err != nil {
		return nil, app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	return attachments, nil
}

// normalizeInlineAttachments gives inline MCP attachments a stable, non-empty identity. #47 and
// #45 still validate every path, declared type, size and scan decision, so this only fills the
// fields the transport omits.
func normalizeInlineAttachments(attachments []app.EvidenceAttachmentInput) []app.EvidenceAttachmentInput {
	out := make([]app.EvidenceAttachmentInput, 0, len(attachments))
	for index, attachment := range attachments {
		if strings.TrimSpace(attachment.ID) == "" {
			attachment.ID = fmt.Sprintf("mcp-att-%04d", index+1)
		}
		if attachment.SizeBytes == 0 {
			attachment.SizeBytes = int64(len(attachment.Content))
		}
		if attachment.Kind == "" {
			attachment.Kind = "regular"
		}
		out = append(out, attachment)
	}
	return out
}

// denyDownload records a refusal with the shared denial audit and the stable reason.
func (s *Service) denyDownload(ctx context.Context, actor app.Actor, export domain.Export, err error) {
	s.recordDownloadDenial(ctx, actor, &export, err)
}

// recordDownloadDenial records the shared authz.denied event and the export-specific denial
// event. It is used even when the export row could not be read, so a refused lookup is not an
// unaudited refusal.
func (s *Service) recordDownloadDenial(ctx context.Context, actor app.Actor, export *domain.Export, err error) {
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason == "" {
		reason = denialReasonForError(err)
	}
	s.recordDenial(ctx, actor, string(reason))
	detail := map[string]any{"reason": string(reason)}
	var targets []domain.ResourceScope
	if export != nil {
		if export.ID != "" {
			detail["export_id"] = export.ID
		}
		targets = export.Scope
	}
	_ = s.recordEvent(ctx, actor, domain.AuditActionEvidenceExportDenied,
		contract.AuditOutcomeDenied, targets, detail)
}

// denialReasonForError maps a non-ExportFailure refusal onto a stable denial reason.
func denialReasonForError(err error) app.ExportFailureReason {
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch authErr.Code {
		case app.AuthCodeUnauthenticated:
			return app.ExportReasonPreauthorizationRequired
		case app.AuthCodePermissionDenied:
			return app.ExportReasonPreauthorizationRequired
		case app.AuthCodeNotFound:
			return app.ExportReasonExportNotFound
		default:
			return app.ExportReasonInternal
		}
	}
	return app.ExportReasonInternal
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

// preauthorizationReminderActor is the internal service principal used for a background expiry
// reminder audit event.
func preauthorizationReminderActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{
			Kind: contract.PrincipalKindService,
			ID:   "export-preauthorization-reminder",
		},
		Transport: domain.TransportInternal,
	}
}

// recordGrantEvent joins the transaction that changed the grant. The identifier is a
// server-generated UUID. Keys containing "authorization" are masked by audit redaction.
func (s *Service) recordGrantEvent(ctx context.Context, repos persistence.Repositories, actor app.Actor,
	action string, grant domain.ExportPreauthorization, detail map[string]any) error {
	detail["grant_id"] = grant.ID
	detail["agent_id"] = grant.GranteeID
	event, err := s.newEvent(actor, action, contract.AuditOutcomeSuccess, grant.Scope, detail)
	if err != nil {
		return err
	}
	if _, err := s.auditor.RecordTx(ctx, repos, event); err != nil {
		return fmt.Errorf("append export audit event %s: %w", action, err)
	}
	return nil
}

// recordEvent appends one audit event through the shared audit service.
func (s *Service) recordEvent(ctx context.Context, actor app.Actor, action string,
	outcome domain.AuditOutcome, targets []domain.ResourceScope, detail map[string]any) error {
	event, err := s.newEvent(actor, action, outcome, targets, detail)
	if err != nil {
		return err
	}
	if _, err := s.auditor.Record(ctx, event); err != nil {
		return fmt.Errorf("append export audit event %s: %w", action, err)
	}
	return nil
}

func (s *Service) newEvent(actor app.Actor, action string, outcome domain.AuditOutcome,
	targets []domain.ResourceScope, detail map[string]any) (domain.AuditEvent, error) {
	eventID, err := s.newID()
	if err != nil {
		return domain.AuditEvent{}, fmt.Errorf("generate export audit event id: %w", err)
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
		agent := actor.Principal.ID
		auditActor.AgentID = &agent
	}
	return domain.AuditEvent{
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
	}, nil
}

// createdAgentID returns the Agent that created the job, or an empty string.
func createdAgentID(export domain.Export) string {
	if export.CreatedByAgentID == nil {
		return ""
	}
	return *export.CreatedByAgentID
}

// actualAgentID returns the Agent that made the current call, or an empty string.
func actualAgentID(actor app.Actor) string {
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		return actor.Principal.ID
	}
	return ""
}

// exportUpdatedAt returns the newest recorded lifecycle instant.
func exportUpdatedAt(export *domain.Export) domain.Timestamp {
	updated := export.CreatedAt
	if export.StartedAt != nil {
		updated = *export.StartedAt
	}
	if export.ReadyAt != nil {
		updated = *export.ReadyAt
	}
	if export.FinishedAt != nil {
		updated = *export.FinishedAt
	}
	return updated
}

// taskIDValue dereferences an optional task identity.
func taskIDValue(value *domain.TaskID) domain.TaskID {
	if value == nil {
		return ""
	}
	return *value
}

// copyAgentID copies an optional Agent identity.
func copyAgentID(value *domain.AgentIdentityID) *domain.AgentIdentityID {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// exportStage projects the lifecycle onto the stable display stage.
func exportStage(status domain.ExportStatus) string {
	switch status {
	case contract.ExportStatusRequested:
		return "requested"
	case contract.ExportStatusQueued:
		return "queued"
	case contract.ExportStatusPreparing:
		return "preparing"
	case contract.ExportStatusPackaging:
		return "packaging"
	case contract.ExportStatusReady:
		return "ready"
	case contract.ExportStatusExpired:
		return "expired"
	case contract.ExportStatusFailed:
		return "failed"
	case contract.ExportStatusCancelled:
		return "cancelled"
	case contract.ExportStatusHeld:
		return "held"
	default:
		return "unknown"
	}
}

// mapFailureCode maps Issue #47's stable job codes onto the MCP failure vocabulary.
func mapFailureCode(code string) app.ExportFailureReason {
	switch domain.ExportFailureCode(code) {
	case domain.ExportFailureScanner:
		return app.ExportReasonScannerUnavailable
	case domain.ExportFailureRedaction, domain.ExportFailureSnapshot, domain.ExportFailureAttachment:
		return app.ExportReasonRedactionIncomplete
	case domain.ExportFailureQuota, domain.ExportFailurePackageTooBig, domain.ExportFailureStorageFull:
		return app.ExportReasonQuotaExceeded
	case domain.ExportFailurePermission:
		return app.ExportReasonPreauthorizationRevoked
	case domain.ExportFailureIntegrity:
		return app.ExportReasonIntegrity
	case "":
		return ""
	default:
		return app.ExportReasonInternal
	}
}

// mapCollectionError maps #44/#45 collection errors onto stable export reasons.
func mapCollectionError(err error) error {
	if err == nil {
		return nil
	}
	var failure *app.ExportFailure
	if errors.As(err, &failure) {
		return err
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch contract.ErrorCode(authErr.Code) {
		case contract.ErrorCodeNotFound:
			return app.NewExportFailure(app.ExportReasonTaskNotFound, err)
		case contract.ErrorCodePermissionDenied:
			return app.NewExportFailure(app.ExportReasonScopeNotCovered, err)
		case contract.ErrorCodeDependencyUnavailable:
			return app.NewExportFailure(app.ExportReasonScannerUnavailable, err)
		case contract.ErrorCodePayloadTooLarge:
			return app.NewExportFailure(app.ExportReasonQuotaExceeded, err)
		default:
			return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
		}
	}
	if errors.Is(err, domain.ErrScanUnavailable) {
		return app.NewExportFailure(app.ExportReasonScannerUnavailable, err)
	}
	if errors.Is(err, domain.ErrRedactionInvalid) || errors.Is(err, domain.ErrRedactionIntegrity) {
		return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	return app.NewExportFailure(app.ExportReasonInternal, err)
}

// mapDownloadError maps the open-download precondition and conflict onto the retention vocabulary
// rather than the cancellation vocabulary mapDurableError uses for other job operations.
func mapDownloadError(err error) error {
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch contract.ErrorCode(authErr.Code) {
		case contract.ErrorCodePreconditionFailed:
			return app.NewExportFailure(app.ExportReasonExportExpired, err)
		case contract.ErrorCodeConflict:
			return app.NewExportFailure(app.ExportReasonExportNotReady, err)
		case contract.ErrorCodeNotFound:
			return app.NewExportFailure(app.ExportReasonExportNotFound, err)
		default:
			return mapDurableError(err)
		}
	}
	return mapDurableError(err)
}

// mapDurableError maps Issue #47's application errors onto stable export reasons.
func mapDurableError(err error) error {
	if err == nil {
		return nil
	}
	var failure *app.ExportFailure
	if errors.As(err, &failure) {
		return err
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch contract.ErrorCode(authErr.Code) {
		case contract.ErrorCodeNotFound:
			return app.NewExportFailure(app.ExportReasonExportNotFound, err)
		case contract.ErrorCodePermissionDenied:
			return app.NewExportFailure(app.ExportReasonScopeNotCovered, err)
		case contract.ErrorCodePayloadTooLarge, contract.ErrorCodeRateLimited:
			return app.NewExportFailure(app.ExportReasonQuotaExceeded, err)
		case contract.ErrorCodeDependencyUnavailable:
			return app.NewExportFailure(app.ExportReasonScannerUnavailable, err)
		case contract.ErrorCodeValidationFailed:
			return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
		case contract.ErrorCodeTaskNotCancellable, contract.ErrorCodeConflict,
			contract.ErrorCodeStateTransitionRejected, contract.ErrorCodePreconditionFailed:
			return app.NewExportFailure(app.ExportReasonExportNotCancellable, err)
		default:
			return app.NewExportFailure(app.ExportReasonInternal, err)
		}
	}
	return app.NewExportFailure(app.ExportReasonInternal, err)
}
