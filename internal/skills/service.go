// Package skills implements the instance-level declarative Skill core (Issue #38).
//
// A Skill is guidance, not an execution surface. The package verifies a configured GitHub source
// or an uploaded bundle, validates the closed declaration and its permission/capability ceiling,
// installs the package atomically, and renders guidance with current-scope Resource context. It
// also implements the optional read-only MCP tool surface and writes the install/update/uninstall/
// invoke audit records.
package skills

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// AuditTx appends one audit event inside the caller's write transaction.
type AuditTx interface {
	RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error)
}

// Config wires the Skill service.
//
// InstallRoot is the instance-controlled root for version directories. GitHub is the configured
// distribution source; an empty Trusted list means every GitHub install is refused as untrusted,
// while a bundle upload remains available. CommitHook is a deterministic fault-injection seam for
// the atomic-replace test.
type Config struct {
	Store             persistence.Store
	AuditTx           AuditTx
	Denials           app.DenialRecorder
	Clock             domain.Clock
	InstallRoot       string
	GitHub            GitHubConfig
	Logger            *slog.Logger
	NewID             func() (string, error)
	InstallCommitHook func() error
}

// Service implements the instance-level Skill core.
type Service struct {
	store       persistence.Store
	audit       AuditTx
	denials     app.DenialRecorder
	clock       domain.Clock
	installRoot string
	sources     *SourceResolver
	installer   *Installer
	logger      *slog.Logger
	newID       func() (string, error)
}

var _ app.SkillService = (*Service)(nil)

// New validates the Skill service configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("skill service requires a store")
	}
	if config.AuditTx == nil {
		return nil, errors.New("skill service requires an audit writer")
	}
	if config.InstallRoot == "" || !filepath.IsAbs(config.InstallRoot) {
		return nil, errors.New("skill service requires an absolute install root")
	}
	root := filepath.Clean(config.InstallRoot)
	if root == string(filepath.Separator) {
		return nil, errors.New("the filesystem root is not a skill install root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create skill install root: %w", err)
	}
	sources, err := NewSourceResolver(config.GitHub)
	if err != nil {
		return nil, err
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	newID := config.NewID
	if newID == nil {
		newID = idgen.UUID
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store: config.Store, audit: config.AuditTx, denials: config.Denials, clock: clock,
		installRoot: root, sources: sources,
		installer: &Installer{CommitHook: config.InstallCommitHook},
		logger:    logger, newID: newID,
	}, nil
}

// ListSkills returns the active Skill installations visible to the caller.
func (s *Service) ListSkills(ctx context.Context, actor app.Actor, filter app.SkillFilter, page app.PageRequest) (app.ListResult[app.SkillInstallView], error) {
	if err := s.authorizeRead(actor); err != nil {
		s.recordDenial(ctx, actor, "", "skill_permission_not_granted")
		return app.ListResult[app.SkillInstallView]{}, err
	}
	if filter.Scope != "" {
		if _, _, err := normalizeSkillFilter(filter); err != nil {
			return app.ListResult[app.SkillInstallView]{}, err
		}
	}
	limit := page.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	cursor := ""
	if page.Cursor != "" {
		decoded, err := decodeSkillCursor(page.Cursor)
		if err != nil {
			return app.ListResult[app.SkillInstallView]{}, skillAuthError(app.AuthCodeValidationFailed, "the skill page cursor is invalid", "cursor", nil)
		}
		cursor = decoded
	}
	installs, err := s.store.Skills().ListActiveSkillInstalls(ctx)
	if err != nil {
		return app.ListResult[app.SkillInstallView]{}, err
	}
	filtered := make([]domain.SkillInstall, 0, len(installs))
	for _, install := range installs {
		if filter.Scope != "" && install.Scope != filter.Scope {
			continue
		}
		if filter.ScopeKey != "" && install.ScopeKey != filter.ScopeKey {
			continue
		}
		filtered = append(filtered, install)
	}
	sort.Slice(filtered, func(i, j int) bool {
		return skillPageKey(filtered[i]) < skillPageKey(filtered[j])
	})
	start := 0
	if cursor != "" {
		for start < len(filtered) && skillPageKey(filtered[start]) <= cursor {
			start++
		}
	}
	end := start + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	views := make([]app.SkillInstallView, 0, end-start)
	for _, install := range filtered[start:end] {
		view, viewErr := s.loadView(ctx, install)
		if viewErr != nil {
			return app.ListResult[app.SkillInstallView]{}, viewErr
		}
		views = append(views, view)
	}
	result := app.ListResult[app.SkillInstallView]{
		Items: views,
		Page:  app.Page{Limit: limit, HasMore: end < len(filtered)},
	}
	if result.Page.HasMore && len(views) > 0 {
		result.Page.NextCursor = encodeSkillCursor(skillPageKey(filtered[end-1]))
	}
	return result, nil
}

// GetSkill returns one active installation.
func (s *Service) GetSkill(ctx context.Context, actor app.Actor, name string, filter app.SkillFilter) (app.SkillInstallView, error) {
	if err := s.authorizeRead(actor); err != nil {
		s.recordDenial(ctx, actor, name, "skill_permission_not_granted")
		return app.SkillInstallView{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(filter)
	if err != nil {
		return app.SkillInstallView{}, err
	}
	view, err := s.loadActive(ctx, name, scope, scopeKey)
	if err != nil {
		return app.SkillInstallView{}, mapSkillPersistenceError(err)
	}
	return view, nil
}

// InstallSkill verifies and atomically installs one declaration.
func (s *Service) InstallSkill(ctx context.Context, actor app.Actor, input app.SkillInstallInput) (app.SkillInstallView, error) {
	if err := s.authorizeManage(actor); err != nil {
		s.recordDenial(ctx, actor, "", "skill_permission_not_granted")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInstallRefused, "", domain.AuditOutcomeDenied,
			skillDetail("", "", input.Source, "refused"), "permission_denied")
		return app.SkillInstallView{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(app.SkillFilter{Scope: input.Scope, ScopeKey: input.ScopeKey})
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInstallRefused, "", domain.AuditOutcomeFailure,
			skillDetail("", "", input.Source, "refused"), "invalid_scope")
		return app.SkillInstallView{}, err
	}
	if actor.Transport != domain.TransportCLI && input.InstallPath != "" {
		return app.SkillInstallView{}, s.denyInstallLocation(ctx, actor, domain.AuditActionSkillInstallRefused, "")
	}
	resolved, err := s.resolveBundle(ctx, input.Source, input.Bundle, input.ExpectedSHA256)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInstallRefused, "", skillOutcomeFor(err),
			skillDetail("", "", input.Source, "refused"), skillRefusalReason(err))
		if errors.Is(err, domain.ErrSkillSourceUntrusted) {
			s.recordDenial(ctx, actor, "", "skill_source_untrusted")
		}
		return app.SkillInstallView{}, mapSkillError(err)
	}
	declaration := resolved.declaration
	if err := declaration.ValidatePermissionsWithin(effectiveSkillPermissions(actor)); err != nil {
		s.recordDenial(ctx, actor, declaration.Name, "skill_permission_escalation")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInstallRefused, declaration.Name, domain.AuditOutcomeDenied,
			skillDetail(declaration.Name, declaration.Version, resolved.source, "refused"), "permission_escalation")
		return app.SkillInstallView{}, mapSkillError(err)
	}
	storedSkill, err := s.store.Skills().GetSkillByName(ctx, declaration.Name)
	exists := err == nil
	if err != nil && !errors.Is(err, persistence.ErrNotFound) {
		return app.SkillInstallView{}, err
	}
	var existingInstall domain.SkillInstall
	installExists := false
	if exists {
		existingInstall, err = s.store.Skills().GetSkillInstall(ctx, scope, scopeKey, storedSkill.ID)
		if err == nil {
			installExists = true
		} else if !errors.Is(err, persistence.ErrNotFound) {
			return app.SkillInstallView{}, err
		}
	}
	if installExists {
		if err := s.checkInstallLocation(ctx, actor, domain.AuditActionSkillInstallRefused, declaration.Name,
			scope, scopeKey, existingInstall); err != nil {
			return app.SkillInstallView{}, err
		}
	}
	installPath := input.InstallPath
	if installPath == "" && installExists {
		installPath = existingInstall.InstallPath
	}
	baseDir, err := s.resolveInstallBase(scope, scopeKey, declaration.Name, installPath)
	if err != nil {
		return app.SkillInstallView{}, mapSkillError(err)
	}
	candidate := domain.SkillInstall{
		InstallPath: baseDir, Version: declaration.Version, ContentSHA256: resolved.contentSHA256,
	}
	if err := s.checkInstallLocation(ctx, actor, domain.AuditActionSkillInstallRefused, declaration.Name,
		scope, scopeKey, candidate); err != nil {
		return app.SkillInstallView{}, err
	}
	if installExists && existingInstall.Status == domain.SkillInstallStatusInstalled {
		if existingInstall.Version == declaration.Version && existingInstall.ContentSHA256 == resolved.contentSHA256 {
			return s.loadView(ctx, existingInstall)
		}
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInstallRefused, declaration.Name, domain.AuditOutcomeFailure,
			skillDetail(declaration.Name, declaration.Version, resolved.source, "refused"), "already_installed")
		return app.SkillInstallView{}, skillAuthError(app.AuthCodeConflict, "the skill is already installed; use the update operation", "", domain.ErrSkillStateConflict)
	}
	now := s.clock.Now()
	skillID := storedSkill.ID
	if !exists {
		skillID, err = s.newID()
		if err != nil {
			return app.SkillInstallView{}, err
		}
	}
	revisionID := ""
	reuseRevision := false
	if exists {
		revisionID, reuseRevision, err = s.reusableRevision(ctx, skillID, declaration.Version, resolved.contentSHA256, resolved.source)
		if err != nil {
			return app.SkillInstallView{}, err
		}
	}
	if revisionID == "" {
		revisionID, err = s.newID()
		if err != nil {
			return app.SkillInstallView{}, err
		}
	}
	installID := ""
	if installExists {
		installID = existingInstall.ID
	} else {
		installID, err = s.newID()
		if err != nil {
			return app.SkillInstallView{}, err
		}
	}
	skill := domain.Skill{
		ID: skillID, Name: declaration.Name, TemplateKind: declaration.TemplateKind,
		Description: declaration.Description, CreatedAt: now, UpdatedAt: now,
	}
	if exists {
		skill.CreatedAt = storedSkill.CreatedAt
	}
	revision := domain.SkillRevision{
		ID: revisionID, SkillID: skillID, Version: declaration.Version, Source: resolved.source,
		ContentSHA256: resolved.contentSHA256, Declaration: declaration,
		InstalledAt: now, InstalledBy: actor.Principal,
	}
	install := domain.SkillInstall{
		ID: installID, SkillID: skillID, SkillName: declaration.Name, Scope: scope,
		ScopeKey: scopeKey, InstallPath: baseDir, RevisionID: revisionID,
		Version: declaration.Version, ContentSHA256: resolved.contentSHA256,
		Pinned: input.Pinned, Status: domain.SkillInstallStatusInstalled,
		InstalledAt: now, UpdatedAt: now,
	}
	outcome, err := s.installer.Apply(InstallOptions{
		BaseDir: baseDir, Version: declaration.Version, ContentSHA256: resolved.contentSHA256,
		RevisionID: revisionID, Declaration: declaration, Now: now,
	})
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInstallRefused, declaration.Name, domain.AuditOutcomeFailure,
			skillDetail(declaration.Name, declaration.Version, resolved.source, "refused"), "install_failed")
		return app.SkillInstallView{}, app.NewAuthError(app.AuthCodeInternal, "the skill package could not be installed atomically")
	}
	detail := skillDetail(declaration.Name, declaration.Version, resolved.source, "installed")
	detail["scope"] = string(scope)
	detail["scope_key"] = scopeKey
	detail["pinned"] = input.Pinned
	txErr := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if exists {
			if err := repos.Skills().UpdateSkill(ctx, skill); err != nil {
				return err
			}
		} else if err := repos.Skills().CreateSkill(ctx, skill); err != nil {
			return err
		}
		if !reuseRevision {
			if err := repos.Skills().CreateSkillRevision(ctx, revision); err != nil {
				return err
			}
		}
		if err := repos.Skills().UpsertSkillInstall(ctx, install); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, actor, domain.AuditActionSkillInstalled, domain.AuditOutcomeSuccess, declaration.Name, detail)
	})
	if txErr != nil {
		if rollbackErr := s.installer.Rollback(outcome); rollbackErr != nil {
			s.logger.Error("roll back skill package after database failure", "error", rollbackErr)
		}
		return app.SkillInstallView{}, txErr
	}
	if err := s.installer.Commit(outcome); err != nil {
		s.logger.Warn("clean up skill pointer backup", "error", err)
	}
	return s.loadView(ctx, install)
}

// UpdateSkill verifies and installs a new revision.
func (s *Service) UpdateSkill(ctx context.Context, actor app.Actor, input app.SkillUpdateInput) (app.SkillUpdateResult, error) {
	if err := s.authorizeManage(actor); err != nil {
		s.recordDenial(ctx, actor, input.Name, "skill_permission_not_granted")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name, domain.AuditOutcomeDenied,
			skillDetail(input.Name, "", input.Source, "refused"), "permission_denied")
		return app.SkillUpdateResult{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(app.SkillFilter{Scope: input.Scope, ScopeKey: input.ScopeKey})
	if err != nil {
		return app.SkillUpdateResult{}, err
	}
	view, err := s.loadActive(ctx, input.Name, scope, scopeKey)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name, domain.AuditOutcomeFailure,
			skillDetail(input.Name, "", input.Source, "refused"), "not_found")
		return app.SkillUpdateResult{}, mapSkillPersistenceError(err)
	}
	if err := s.checkInstallLocation(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name,
		scope, scopeKey, view.Install); err != nil {
		return app.SkillUpdateResult{}, err
	}
	if view.Install.Pinned && (input.Pinned == nil || *input.Pinned) {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name, domain.AuditOutcomeFailure,
			skillDetail(input.Name, view.Install.Version, view.Revision.Source, "refused"), "version_pinned")
		return app.SkillUpdateResult{}, skillAuthError(app.AuthCodeConflict, "the skill installation is version-pinned", "", domain.ErrSkillPinned)
	}
	resolved, err := s.resolveBundle(ctx, input.Source, input.Bundle, input.ExpectedSHA256)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name, skillOutcomeFor(err),
			skillDetail(input.Name, "", input.Source, "refused"), skillRefusalReason(err))
		if errors.Is(err, domain.ErrSkillSourceUntrusted) {
			s.recordDenial(ctx, actor, input.Name, "skill_source_untrusted")
		}
		return app.SkillUpdateResult{}, mapSkillError(err)
	}
	declaration := resolved.declaration
	if declaration.Name != view.Skill.Name {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name, domain.AuditOutcomeFailure,
			skillDetail(input.Name, declaration.Version, resolved.source, "refused"), "name_mismatch")
		return app.SkillUpdateResult{}, skillAuthError(app.AuthCodeValidationFailed, "the declaration name does not match the installed skill", "name", nil)
	}
	if err := declaration.ValidatePermissionsWithin(effectiveSkillPermissions(actor)); err != nil {
		s.recordDenial(ctx, actor, declaration.Name, "skill_permission_escalation")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, declaration.Name, domain.AuditOutcomeDenied,
			skillDetail(declaration.Name, declaration.Version, resolved.source, "refused"), "permission_escalation")
		return app.SkillUpdateResult{}, mapSkillError(err)
	}
	candidate := domain.SkillInstall{
		InstallPath: view.Install.InstallPath, Version: declaration.Version, ContentSHA256: resolved.contentSHA256,
	}
	if err := s.checkInstallLocation(ctx, actor, domain.AuditActionSkillUpdateRefused, input.Name,
		scope, scopeKey, candidate); err != nil {
		return app.SkillUpdateResult{}, err
	}
	if view.Install.Version == declaration.Version && view.Install.ContentSHA256 != resolved.contentSHA256 {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, declaration.Name, domain.AuditOutcomeFailure,
			skillDetail(declaration.Name, declaration.Version, resolved.source, "refused"), "version_digest_conflict")
		return app.SkillUpdateResult{}, skillAuthError(app.AuthCodeConflict, "the version is already installed with a different content digest", "", domain.ErrSkillStateConflict)
	}
	if view.Install.Version == declaration.Version && view.Install.ContentSHA256 == resolved.contentSHA256 {
		if input.Pinned != nil && *input.Pinned != view.Install.Pinned {
			view.Install.Pinned = *input.Pinned
			view.Install.UpdatedAt = s.clock.Now()
			if err := s.store.Skills().UpsertSkillInstall(ctx, view.Install); err != nil {
				return app.SkillUpdateResult{}, err
			}
		}
		return app.SkillUpdateResult{Skill: view, Updated: false, PreviousVersion: view.Install.Version}, nil
	}
	now := s.clock.Now()
	revisionID, reuseRevision, err := s.reusableRevision(ctx, view.Skill.ID, declaration.Version, resolved.contentSHA256, resolved.source)
	if err != nil {
		return app.SkillUpdateResult{}, err
	}
	if revisionID == "" {
		revisionID, err = s.newID()
		if err != nil {
			return app.SkillUpdateResult{}, err
		}
	}
	skill := view.Skill
	skill.Description = declaration.Description
	skill.TemplateKind = declaration.TemplateKind
	skill.UpdatedAt = now
	revision := domain.SkillRevision{
		ID: revisionID, SkillID: view.Skill.ID, Version: declaration.Version,
		Source: resolved.source, ContentSHA256: resolved.contentSHA256, Declaration: declaration,
		InstalledAt: now, InstalledBy: actor.Principal,
	}
	install := view.Install
	previousVersion := install.Version
	install.RevisionID = revisionID
	install.Version = declaration.Version
	install.ContentSHA256 = resolved.contentSHA256
	install.Status = domain.SkillInstallStatusInstalled
	install.UpdatedAt = now
	if input.Pinned != nil {
		install.Pinned = *input.Pinned
	}
	outcome, err := s.installer.Apply(InstallOptions{
		BaseDir: install.InstallPath, Version: declaration.Version, ContentSHA256: resolved.contentSHA256,
		RevisionID: revisionID, Declaration: declaration, Now: now,
	})
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUpdateRefused, declaration.Name, domain.AuditOutcomeFailure,
			skillDetail(declaration.Name, declaration.Version, resolved.source, "refused"), "install_failed")
		return app.SkillUpdateResult{}, app.NewAuthError(app.AuthCodeInternal, "the skill package could not be replaced atomically")
	}
	detail := skillDetail(declaration.Name, declaration.Version, resolved.source, "updated")
	detail["scope"] = string(scope)
	detail["scope_key"] = scopeKey
	detail["pinned"] = install.Pinned
	detail["previous_version"] = previousVersion
	txErr := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Skills().UpdateSkill(ctx, skill); err != nil {
			return err
		}
		if !reuseRevision {
			if err := repos.Skills().CreateSkillRevision(ctx, revision); err != nil {
				return err
			}
		}
		if err := repos.Skills().UpsertSkillInstall(ctx, install); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, actor, domain.AuditActionSkillUpdated, domain.AuditOutcomeSuccess, declaration.Name, detail)
	})
	if txErr != nil {
		if rollbackErr := s.installer.Rollback(outcome); rollbackErr != nil {
			s.logger.Error("roll back skill package after database failure", "error", rollbackErr)
		}
		return app.SkillUpdateResult{}, txErr
	}
	if err := s.installer.Commit(outcome); err != nil {
		s.logger.Warn("clean up skill pointer backup", "error", err)
	}
	updatedView, err := s.loadView(ctx, install)
	if err != nil {
		return app.SkillUpdateResult{}, err
	}
	return app.SkillUpdateResult{Skill: updatedView, Updated: true, PreviousVersion: previousVersion}, nil
}

// CheckSkillUpdate reports the configured GitHub source's available declaration.
func (s *Service) CheckSkillUpdate(ctx context.Context, actor app.Actor, name string, filter app.SkillFilter) (app.SkillUpdateCheck, error) {
	if err := s.authorizeRead(actor); err != nil {
		s.recordDenial(ctx, actor, name, "skill_permission_not_granted")
		return app.SkillUpdateCheck{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(filter)
	if err != nil {
		return app.SkillUpdateCheck{}, err
	}
	view, err := s.loadActive(ctx, name, scope, scopeKey)
	if err != nil {
		return app.SkillUpdateCheck{}, mapSkillPersistenceError(err)
	}
	source := view.Revision.Source
	if source.Kind != domain.SkillSourceGitHub {
		return app.SkillUpdateCheck{}, skillAuthError(app.AuthCodeValidationFailed, "an update check requires a GitHub source", "source", nil)
	}
	fetched, err := s.sources.Fetch(ctx, source)
	if err != nil {
		return app.SkillUpdateCheck{}, mapSkillError(err)
	}
	declaration, err := ParseBundle(fetched.Body)
	if err != nil {
		return app.SkillUpdateCheck{}, mapSkillError(err)
	}
	if declaration.Name != view.Skill.Name {
		return app.SkillUpdateCheck{}, skillAuthError(app.AuthCodeValidationFailed, "the fetched declaration name does not match the installed skill", "name", nil)
	}
	available := declaration.Version
	updateAvailable := available != view.Install.Version || fetched.SHA256 != view.Install.ContentSHA256
	return app.SkillUpdateCheck{
		Name: view.Skill.Name, Scope: scope, ScopeKey: scopeKey,
		CurrentVersion: view.Install.Version, CurrentSHA256: view.Install.ContentSHA256,
		AvailableVersion: available, AvailableSHA256: fetched.SHA256,
		UpdateAvailable: updateAvailable, Pinned: view.Install.Pinned, Source: source,
	}, nil
}

// UninstallSkill detaches an installation without touching task rows.
func (s *Service) UninstallSkill(ctx context.Context, actor app.Actor, name string, filter app.SkillFilter) (app.SkillUninstallResult, error) {
	if err := s.authorizeManage(actor); err != nil {
		s.recordDenial(ctx, actor, name, "skill_permission_not_granted")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUninstallRefused, name, domain.AuditOutcomeDenied,
			skillDetail(name, "", domain.SkillSource{}, "refused"), "permission_denied")
		return app.SkillUninstallResult{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(filter)
	if err != nil {
		return app.SkillUninstallResult{}, err
	}
	view, err := s.loadActive(ctx, name, scope, scopeKey)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUninstallRefused, name, domain.AuditOutcomeFailure,
			skillDetail(name, "", domain.SkillSource{}, "refused"), "not_found")
		return app.SkillUninstallResult{}, mapSkillPersistenceError(err)
	}
	if err := s.checkInstallLocation(ctx, actor, domain.AuditActionSkillUninstallRefused, name,
		scope, scopeKey, view.Install); err != nil {
		return app.SkillUninstallResult{}, err
	}
	outcome, err := s.installer.Detach(view.Install.InstallPath)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillUninstallRefused, name, domain.AuditOutcomeFailure,
			skillDetail(name, view.Install.Version, view.Revision.Source, "refused"), "detach_failed")
		return app.SkillUninstallResult{}, app.NewAuthError(app.AuthCodeInternal, "the Skill installation could not be detached")
	}
	now := s.clock.Now()
	install := view.Install
	install.Status = domain.SkillInstallStatusUninstalled
	install.UpdatedAt = now
	detail := skillDetail(name, view.Install.Version, view.Revision.Source, "uninstalled")
	detail["scope"] = string(scope)
	detail["scope_key"] = scopeKey
	txErr := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Skills().UpsertSkillInstall(ctx, install); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, actor, domain.AuditActionSkillUninstalled, domain.AuditOutcomeSuccess, name, detail)
	})
	if txErr != nil {
		if rollbackErr := s.installer.RollbackUninstall(outcome); rollbackErr != nil {
			s.logger.Error("restore skill pointer after database failure", "error", rollbackErr)
		}
		return app.SkillUninstallResult{}, txErr
	}
	if err := s.installer.CompleteUninstall(outcome, false); err != nil {
		s.logger.Warn("clean up skill installation", "error", err)
	}
	view.Install = install
	return app.SkillUninstallResult{Skill: view}, nil
}

// InvokeSkill renders one declaration with validated parameters and current-resource context.
func (s *Service) InvokeSkill(ctx context.Context, actor app.Actor, input app.SkillInvokeInput) (domain.SkillInvocation, error) {
	if err := s.authorizeRead(actor); err != nil {
		s.recordDenial(ctx, actor, input.Name, "skill_permission_not_granted")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, domain.AuditOutcomeDenied,
			skillDetail(input.Name, "", domain.SkillSource{}, "refused"), "permission_denied")
		return domain.SkillInvocation{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(app.SkillFilter{Scope: input.Scope, ScopeKey: input.ScopeKey})
	if err != nil {
		return domain.SkillInvocation{}, err
	}
	view, err := s.loadActive(ctx, input.Name, scope, scopeKey)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, domain.AuditOutcomeFailure,
			skillDetail(input.Name, "", domain.SkillSource{}, "refused"), "not_found")
		return domain.SkillInvocation{}, mapSkillPersistenceError(err)
	}
	declaration := view.Revision.Declaration
	if err := declaration.ValidatePermissionsWithin(effectiveSkillPermissions(actor)); err != nil {
		s.recordDenial(ctx, actor, input.Name, "skill_permission_not_granted")
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, domain.AuditOutcomeDenied,
			skillDetail(input.Name, view.Install.Version, view.Revision.Source, "refused"), "permission_not_granted")
		return domain.SkillInvocation{}, mapSkillError(err)
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		if !actor.GrantsResolved {
			s.recordDenial(ctx, actor, input.Name, "agent_grants_unresolved")
			s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, domain.AuditOutcomeDenied,
				skillDetail(input.Name, view.Install.Version, view.Revision.Source, "refused"), "agent_grants_unresolved")
			return domain.SkillInvocation{}, skillAuthError(app.AuthCodePermissionDenied, "the Agent grants are not resolved", "", nil)
		}
		if err := declaration.ValidateCapabilitiesWithin(actor.Capabilities); err != nil {
			s.recordDenial(ctx, actor, input.Name, "skill_capability_not_granted")
			s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, domain.AuditOutcomeDenied,
				skillDetail(input.Name, view.Install.Version, view.Revision.Source, "refused"), "capability_not_granted")
			return domain.SkillInvocation{}, mapSkillError(err)
		}
	}
	parameters := input.Parameters
	if parameters == nil {
		parameters = map[string]string{}
	}
	contextResources, err := s.resolveContext(ctx, actor, declaration, parameters)
	if err != nil {
		reason := "context_refused"
		var authErr *app.AuthError
		if errors.As(err, &authErr) {
			reason = authErr.Code
		}
		s.recordDenial(ctx, actor, input.Name, reason)
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, domain.AuditOutcomeDenied,
			skillDetail(input.Name, view.Install.Version, view.Revision.Source, "refused"), reason)
		return domain.SkillInvocation{}, mapSkillError(err)
	}
	content, err := domain.RenderSkillContent(declaration, parameters, contextResources)
	if err != nil {
		s.recordSkillRefusal(ctx, actor, domain.AuditActionSkillInvokeRefused, input.Name, skillOutcomeFor(err),
			skillDetail(input.Name, view.Install.Version, view.Revision.Source, "refused"), skillRefusalReason(err))
		return domain.SkillInvocation{}, mapSkillError(err)
	}
	now := s.clock.Now()
	detail := skillDetail(input.Name, view.Install.Version, view.Revision.Source, "rendered")
	detail["scope"] = string(scope)
	detail["scope_key"] = scopeKey
	detail["parameter_names"] = skillParameterNames(declaration.Parameters)
	detail["context_resource_count"] = len(contextResources)
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.appendAudit(ctx, repos, actor, domain.AuditActionSkillInvoked, domain.AuditOutcomeSuccess, input.Name, detail)
	}); err != nil {
		return domain.SkillInvocation{}, err
	}
	return domain.SkillInvocation{
		Name: view.Skill.Name, Version: view.Install.Version, Source: view.Revision.Source,
		ContentSHA256: view.Install.ContentSHA256, Content: content, Parameters: parameters,
		Context: contextResources, InvokedAt: now,
	}, nil
}

// ClientPackage renders the package for one selected client. The CLI writes the returned files
// into its local client directory; Web serves the same files as a download.
func (s *Service) ClientPackage(ctx context.Context, actor app.Actor, name string, filter app.SkillFilter, client string) (app.SkillClientPackage, error) {
	if err := s.authorizeRead(actor); err != nil {
		s.recordDenial(ctx, actor, name, "skill_permission_not_granted")
		return app.SkillClientPackage{}, err
	}
	kind := ClientKind(client)
	if err := ValidateClient(kind); err != nil {
		return app.SkillClientPackage{}, mapSkillError(err)
	}
	scope, scopeKey, err := normalizeSkillFilter(filter)
	if err != nil {
		return app.SkillClientPackage{}, err
	}
	view, err := s.loadActive(ctx, name, scope, scopeKey)
	if err != nil {
		return app.SkillClientPackage{}, mapSkillPersistenceError(err)
	}
	packages, err := BuildClientPackages(view.Revision.Declaration, []ClientKind{kind})
	if err != nil {
		return app.SkillClientPackage{}, mapSkillError(err)
	}
	selected := packages[0]
	files := make(map[string]string, len(selected.Files))
	for path, content := range selected.Files {
		files[path] = content
	}
	return app.SkillClientPackage{
		Client: string(selected.Client), Name: view.Skill.Name,
		Version: view.Install.Version, Files: files,
	}, nil
}

// DownloadSkill returns the canonical declaration bundle for Web or CLI installation.
func (s *Service) DownloadSkill(ctx context.Context, actor app.Actor, name string, filter app.SkillFilter) (app.SkillDownload, error) {
	if err := s.authorizeRead(actor); err != nil {
		s.recordDenial(ctx, actor, name, "skill_permission_not_granted")
		return app.SkillDownload{}, err
	}
	scope, scopeKey, err := normalizeSkillFilter(filter)
	if err != nil {
		return app.SkillDownload{}, err
	}
	view, err := s.loadActive(ctx, name, scope, scopeKey)
	if err != nil {
		return app.SkillDownload{}, mapSkillPersistenceError(err)
	}
	bundle, err := EncodeBundle(view.Revision.Declaration)
	if err != nil {
		return app.SkillDownload{}, err
	}
	return app.SkillDownload{
		Name: view.Skill.Name, Version: view.Install.Version, Source: view.Revision.Source,
		ContentSHA256: view.Install.ContentSHA256, BundleSHA256: SHA256Hex(bundle),
		Filename: view.Skill.Name + "-" + view.Install.Version + ".skill.json", Bytes: bundle,
	}, nil
}

type resolvedSkillBundle struct {
	declaration   domain.SkillDeclaration
	source        domain.SkillSource
	contentSHA256 string
}

func (s *Service) resolveBundle(ctx context.Context, source domain.SkillSource, bundle []byte, expected string) (resolvedSkillBundle, error) {
	switch source.Kind {
	case domain.SkillSourceGitHub:
		if expected == "" {
			expected = source.SHA256
		}
		if expected == "" {
			return resolvedSkillBundle{}, fmt.Errorf("%w: a GitHub install requires an expected SHA-256", domain.ErrSkillDeclaration)
		}
		fetched, err := s.sources.Fetch(ctx, source)
		if err != nil {
			return resolvedSkillBundle{}, err
		}
		digest, err := VerifySkillSHA256(fetched.Body, expected)
		if err != nil {
			return resolvedSkillBundle{}, err
		}
		declaration, err := ParseBundle(fetched.Body)
		if err != nil {
			return resolvedSkillBundle{}, err
		}
		provenance := domain.SkillSource{
			Kind: domain.SkillSourceGitHub, Repository: source.Repository, Ref: source.Ref,
			Path: source.Path, SHA256: digest,
		}
		if err := provenance.Validate(); err != nil {
			return resolvedSkillBundle{}, err
		}
		declaration.Source = provenance
		if err := declaration.Validate(); err != nil {
			return resolvedSkillBundle{}, err
		}
		return resolvedSkillBundle{declaration: declaration, source: provenance, contentSHA256: digest}, nil
	case domain.SkillSourceBundle:
		if len(bundle) == 0 {
			return resolvedSkillBundle{}, fmt.Errorf("%w: an uploaded bundle is empty", domain.ErrSkillDeclaration)
		}
		declaration, err := ParseBundle(bundle)
		if err != nil {
			return resolvedSkillBundle{}, err
		}
		digest := SHA256Hex(bundle)
		if expected == "" {
			expected = source.SHA256
		}
		if expected != "" {
			if _, err := VerifySkillSHA256(bundle, expected); err != nil {
				return resolvedSkillBundle{}, err
			}
		}
		provenance := declaration.Source
		switch provenance.Kind {
		case domain.SkillSourceGitHub:
			if provenance.SHA256 == "" {
				provenance.SHA256 = digest
			}
		case domain.SkillSourceBundle:
			if provenance.SHA256 == "" {
				provenance.SHA256 = digest
			}
		case "":
			provenance = domain.SkillSource{Kind: domain.SkillSourceBundle, SHA256: digest}
		default:
			return resolvedSkillBundle{}, fmt.Errorf("%w: unknown bundle provenance", domain.ErrSkillDeclaration)
		}
		if err := provenance.Validate(); err != nil {
			return resolvedSkillBundle{}, err
		}
		contentSHA := provenance.SHA256
		if contentSHA == "" {
			contentSHA = digest
			provenance.SHA256 = digest
		}
		declaration.Source = provenance
		if err := declaration.Validate(); err != nil {
			return resolvedSkillBundle{}, err
		}
		return resolvedSkillBundle{declaration: declaration, source: provenance, contentSHA256: contentSHA}, nil
	default:
		return resolvedSkillBundle{}, fmt.Errorf("%w: an install requires a GitHub or bundle source", domain.ErrSkillDeclaration)
	}
}

func (s *Service) resolveContext(ctx context.Context, actor app.Actor, declaration domain.SkillDeclaration, parameters map[string]string) ([]domain.SkillContextResource, error) {
	if declaration.Context == nil || len(declaration.Context.ResourceKinds) == 0 {
		return nil, nil
	}
	if !actor.Can(domain.PermissionResourcesRead) {
		return nil, skillAuthError(app.AuthCodePermissionDenied, "the skill requests Resource context but the caller cannot read Resources", "", nil)
	}
	scope := actor.NodeScope()
	if !actor.HasInstanceScope() && scope.Empty() {
		return nil, skillAuthError(app.AuthCodePermissionDenied, "the skill context is outside the caller's resource scope", "", nil)
	}
	filter := persistence.ResourceFilter{
		Kinds: declaration.Context.ResourceKinds, Scoped: true, Unrestricted: scope.Unrestricted,
		AllowedNodeIDs: scope.NodeIDs, AllowedNodeGroupIDs: scope.GroupIDs,
	}
	if declaration.Context.NodeScoped {
		nodeID := parameters["node_id"]
		filter.NodeID = &nodeID
	}
	page, err := s.store.Telemetry().ListResources(ctx, filter, persistence.Page{Limit: domain.SkillMaxContextResources})
	if err != nil {
		return nil, err
	}
	collector := redaction.NewCollector(contract.RedactionProfileStandard, s.clock)
	resources := make([]domain.SkillContextResource, 0, len(page.Items))
	for _, resource := range page.Items {
		displayName := resource.DisplayName
		if scrubbed, changed := collector.Scrub(displayName); changed {
			displayName = scrubbed
		}
		if domain.LooksLikeSecret(displayName) {
			displayName = "[redacted]"
		}
		resources = append(resources, domain.SkillContextResource{
			ID: resource.ID, Kind: resource.Kind, NodeID: resource.NodeID, DisplayName: displayName,
		})
	}
	return resources, nil
}

func (s *Service) reusableRevision(ctx context.Context, skillID, version, digest string, source domain.SkillSource) (string, bool, error) {
	revisions, err := s.store.Skills().ListSkillRevisions(ctx, skillID)
	if err != nil {
		return "", false, err
	}
	for _, revision := range revisions {
		if revision.Version == version && revision.ContentSHA256 == digest &&
			revision.Source.Kind == source.Kind && revision.Source.Repository == source.Repository &&
			revision.Source.Ref == source.Ref && revision.Source.Path == source.Path {
			return revision.ID, true, nil
		}
	}
	return "", false, nil
}

func (s *Service) loadActive(ctx context.Context, name string, scope domain.SkillInstallScope, scopeKey string) (app.SkillInstallView, error) {
	if err := domain.ValidateSkillName(name); err != nil {
		return app.SkillInstallView{}, mapSkillError(err)
	}
	skill, err := s.store.Skills().GetSkillByName(ctx, name)
	if err != nil {
		return app.SkillInstallView{}, err
	}
	install, err := s.store.Skills().GetSkillInstall(ctx, scope, scopeKey, skill.ID)
	if err != nil {
		return app.SkillInstallView{}, err
	}
	if install.Status != domain.SkillInstallStatusInstalled {
		return app.SkillInstallView{}, persistence.ErrNotFound
	}
	return s.loadView(ctx, install)
}

func (s *Service) loadView(ctx context.Context, install domain.SkillInstall) (app.SkillInstallView, error) {
	skill, err := s.store.Skills().GetSkill(ctx, install.SkillID)
	if err != nil {
		return app.SkillInstallView{}, err
	}
	revision, err := s.store.Skills().GetSkillRevision(ctx, install.RevisionID)
	if err != nil {
		return app.SkillInstallView{}, err
	}
	return app.SkillInstallView{Skill: skill, Install: install, Revision: revision}, nil
}

func (s *Service) resolveInstallBase(scope domain.SkillInstallScope, scopeKey, name, custom string) (string, error) {
	if custom != "" {
		if !filepath.IsAbs(custom) {
			return "", fmt.Errorf("%w: a custom skill install path must be absolute", domain.ErrSkillDeclaration)
		}
		cleaned := filepath.Clean(custom)
		if cleaned == string(filepath.Separator) {
			return "", fmt.Errorf("%w: the filesystem root is not a skill install path", domain.ErrSkillDeclaration)
		}
		return cleaned, nil
	}
	if err := domain.ValidateSkillName(name); err != nil {
		return "", err
	}
	base := filepath.Join(s.installRoot, string(scope), scopeKey, name)
	if err := ensureWithin(s.installRoot, base); err != nil {
		return "", err
	}
	return base, nil
}

func (s *Service) authorizeRead(actor app.Actor) error {
	if actor.Principal.ID == "" {
		return skillAuthError(app.AuthCodePermissionDenied, "the caller is not authenticated", "", nil)
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		if actor.OwningUserID == nil || *actor.OwningUserID == "" {
			return skillAuthError(app.AuthCodePermissionDenied, "the Agent actor has no owning user", "", nil)
		}
		if !actor.GrantsResolved {
			return skillAuthError(app.AuthCodePermissionDenied, "the Agent grants are not resolved", "", nil)
		}
	}
	if !actor.Can(domain.PermissionSkillsRead) {
		return skillAuthError(app.AuthCodePermissionDenied, "the caller cannot read Skills", "", nil)
	}
	if !actor.HasInstanceScope() && actor.NodeScope().Empty() {
		return skillAuthError(app.AuthCodePermissionDenied, "the caller has no resource scope", "", nil)
	}
	return nil
}

func (s *Service) authorizeManage(actor app.Actor) error {
	if actor.Principal.ID == "" || actor.Principal.Kind != contract.PrincipalKindUser {
		return skillAuthError(app.AuthCodePermissionDenied, "only a human Owner or Admin may manage Skills", "", nil)
	}
	if !actor.Can(domain.PermissionSkillsManage) {
		return skillAuthError(app.AuthCodePermissionDenied, "the caller cannot manage Skills", "", nil)
	}
	if !actor.HasInstanceScope() {
		return skillAuthError(app.AuthCodePermissionDenied, "managing Skills requires the instance scope", "", nil)
	}
	return nil
}

func (s *Service) recordDenial(ctx context.Context, actor app.Actor, name, reason string) {
	if s.denials == nil {
		return
	}
	target := make([]domain.ResourceScope, 0, 1)
	if name != "" {
		target = append(target, skillAuditScope(name))
	}
	if err := s.denials.RecordDenial(ctx, actor, target, reason); err != nil {
		s.logger.Warn("record skill authorization denial", "error", err)
	}
}

func (s *Service) recordSkillRefusal(ctx context.Context, actor app.Actor, action, name string, outcome domain.AuditOutcome, detail map[string]any, reason string) {
	detail = copySkillDetail(detail)
	detail["result"] = "refused"
	detail["reason"] = reason
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.appendAudit(ctx, repos, actor, action, outcome, name, detail)
	})
	if err != nil {
		s.logger.Warn("record skill refusal", "action", action, "error", err)
	}
}

func (s *Service) appendAudit(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, outcome domain.AuditOutcome, name string, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return err
	}
	now := s.clock.Now()
	event := domain.AuditEvent{
		ID: eventID, OccurredAt: now, RecordedAt: now, Action: action, Outcome: outcome,
		Actor:     skillAuditActor(actor),
		RequestID: actor.RequestID, Transport: actor.Transport,
		Sensitivity: contract.SensitivityInternal,
		Redaction:   domain.RedactionRecord{Profile: contract.RedactionProfileStandard},
		Detail:      detail,
	}
	if name != "" {
		event.Target = []domain.ResourceScope{skillAuditScope(name)}
	}
	_, err = s.audit.RecordTx(ctx, repos, event)
	return err
}

// skillAuditScope is the audit target of a Skill operation; it is not a task binding.
func skillAuditScope(name string) domain.ResourceScope {
	return domain.ResourceScope{Type: contract.ScopeTypeResource, ID: "skill:" + name}
}

func normalizeSkillFilter(filter app.SkillFilter) (domain.SkillInstallScope, string, error) {
	scope := filter.Scope
	if scope == "" {
		scope = domain.SkillInstallScopeGlobal
	}
	if err := domain.ValidateSkillInstallScope(scope); err != nil {
		return "", "", skillAuthError(app.AuthCodeValidationFailed, "the skill install scope is invalid", "scope", err)
	}
	scopeKey := strings.TrimSpace(filter.ScopeKey)
	if scope == domain.SkillInstallScopeGlobal {
		if scopeKey != "" {
			return "", "", skillAuthError(app.AuthCodeValidationFailed, "a global skill install must not carry a project key", "scope_key", nil)
		}
		return scope, "", nil
	}
	if err := domain.ValidateSkillScopeKey(scopeKey); err != nil {
		return "", "", skillAuthError(app.AuthCodeValidationFailed, "the project scope key is invalid", "scope_key", err)
	}
	return scope, scopeKey, nil
}

func effectiveSkillPermissions(actor app.Actor) []domain.Permission {
	if actor.Permissions != nil {
		return actor.Permissions
	}
	if actor.Principal.Kind == contract.PrincipalKindUser && domain.IsKnownRole(actor.Role) {
		return domain.PermissionsForRole(actor.Role)
	}
	return nil
}

func skillAuthError(code, detail, field string, cause error) *app.AuthError {
	authErr := app.NewAuthError(code, detail)
	authErr.Field = field
	authErr.Cause = cause
	return authErr
}

func mapSkillError(err error) error {
	if err == nil {
		return nil
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		return authErr
	}
	switch {
	case errors.Is(err, domain.ErrSkillSourceUntrusted):
		return skillAuthError(app.AuthCodePermissionDenied, "the skill source is not configured or trusted", "source", err)
	case errors.Is(err, domain.ErrSkillHashMismatch):
		return skillAuthError(app.AuthCodePreconditionFailed, "the skill content does not match the expected SHA-256", "sha256", err)
	case errors.Is(err, domain.ErrSkillSourceUnavailable):
		return skillAuthError(app.AuthCodeDependencyUnavailable, "the configured GitHub skill source is unavailable", "source", err)
	case errors.Is(err, domain.ErrSkillEmbeddedScript):
		return skillAuthError(app.AuthCodeValidationFailed, "the skill must be declarative; embedded scripts and commands are refused", "declaration", err)
	case errors.Is(err, domain.ErrSkillSecretMaterial):
		return skillAuthError(app.AuthCodeValidationFailed, "the skill content contains credential material", "declaration", err)
	case errors.Is(err, domain.ErrSkillPermissionEscalation):
		return skillAuthError(app.AuthCodePermissionDenied, "the skill declares permissions outside the caller's ceiling", "required_permissions", err)
	case errors.Is(err, domain.ErrSkillCapabilityEscalation):
		return skillAuthError(app.AuthCodePermissionDenied, "the skill declares Agent capabilities outside the caller's ceiling", "required_capabilities", err)
	case errors.Is(err, domain.ErrSkillPinned):
		return skillAuthError(app.AuthCodeConflict, "the skill installation is version-pinned", "", err)
	case errors.Is(err, domain.ErrSkillStateConflict):
		return skillAuthError(app.AuthCodeConflict, "the skill state conflicts with the request", "", err)
	case errors.Is(err, domain.ErrSkillDeclaration):
		return skillAuthError(app.AuthCodeValidationFailed, "the skill declaration is invalid", "declaration", err)
	default:
		return err
	}
}

func mapSkillPersistenceError(err error) error {
	if errors.Is(err, persistence.ErrNotFound) {
		return app.NewAuthError(app.AuthCodeNotFound, "the skill installation was not found")
	}
	return err
}

func skillOutcomeFor(err error) domain.AuditOutcome {
	if errors.Is(err, domain.ErrSkillPermissionEscalation) || errors.Is(err, domain.ErrSkillCapabilityEscalation) ||
		errors.Is(err, domain.ErrSkillSourceUntrusted) {
		return domain.AuditOutcomeDenied
	}
	return domain.AuditOutcomeFailure
}

func skillRefusalReason(err error) string {
	switch {
	case errors.Is(err, domain.ErrSkillSourceUntrusted):
		return "source_untrusted"
	case errors.Is(err, domain.ErrSkillHashMismatch):
		return "hash_mismatch"
	case errors.Is(err, domain.ErrSkillSourceUnavailable):
		return "source_unavailable"
	case errors.Is(err, domain.ErrSkillEmbeddedScript):
		return "embedded_script"
	case errors.Is(err, domain.ErrSkillSecretMaterial):
		return "secret_material"
	case errors.Is(err, domain.ErrSkillPermissionEscalation):
		return "permission_escalation"
	case errors.Is(err, domain.ErrSkillCapabilityEscalation):
		return "capability_escalation"
	case errors.Is(err, domain.ErrSkillPinned):
		return "version_pinned"
	case errors.Is(err, domain.ErrSkillStateConflict):
		return "state_conflict"
	default:
		return "invalid_declaration"
	}
}

func skillDetail(name, version string, source domain.SkillSource, result string) map[string]any {
	return map[string]any{
		"skill": name, "version": version, "source_kind": string(source.Kind),
		"source_repository": source.Repository, "source_ref": source.Ref,
		"source_path": source.Path, "source_sha256": source.SHA256, "result": result,
	}
}

func copySkillDetail(detail map[string]any) map[string]any {
	copied := make(map[string]any, len(detail)+2)
	for key, value := range detail {
		copied[key] = value
	}
	return copied
}

func skillAuditActor(actor app.Actor) domain.AuditActor {
	auditActor := domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind, OwningUserID: actor.OwningUserID}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	return auditActor
}

func skillParameterNames(parameters []domain.SkillParameter) []string {
	names := make([]string, 0, len(parameters))
	for _, parameter := range parameters {
		names = append(names, parameter.Name)
	}
	sort.Strings(names)
	return names
}

func skillPageKey(install domain.SkillInstall) string {
	return install.SkillName + "\x00" + string(install.Scope) + "\x00" + install.ScopeKey
}

func encodeSkillCursor(key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(key))
}

func decodeSkillCursor(cursor string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func versionDirectoryName(version, digest string) string {
	if len(digest) < 12 {
		return version
	}
	return version + "-" + digest[:12]
}
