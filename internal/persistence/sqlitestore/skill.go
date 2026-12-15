package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// skillRepo stores the instance-level Skill core (Issue #38).
type skillRepo struct {
	r *repos
}

var _ persistence.SkillRepository = (*skillRepo)(nil)

const skillColumns = `id, name, template_kind, description, created_at, updated_at`

const skillRevisionColumns = `id, skill_id, version, source_kind, source_repository, source_ref,
	source_path, content_sha256, declaration_json, installed_by_kind, installed_by_id, installed_at`

const skillInstallColumns = `id, skill_id, skill_name, scope, scope_key, install_path, revision_id,
	version, content_sha256, pinned, status, installed_at, updated_at`

// CreateSkill inserts one Skill identity.
func (r *skillRepo) CreateSkill(ctx context.Context, skill domain.Skill) error {
	if err := skill.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO skills (`+skillColumns+`)
			VALUES (?, ?, ?, ?, ?, ?)`,
			skill.ID, skill.Name, string(skill.TemplateKind), skill.Description,
			formatTime(skill.CreatedAt), formatTime(skill.UpdatedAt))
		return err
	})
}

// UpdateSkill updates the mutable identity metadata.
func (r *skillRepo) UpdateSkill(ctx context.Context, skill domain.Skill) error {
	if err := skill.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `UPDATE skills
			SET template_kind = ?, description = ?, updated_at = ?
			WHERE id = ?`,
			string(skill.TemplateKind), skill.Description, formatTime(skill.UpdatedAt), skill.ID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// GetSkill returns one Skill identity.
func (r *skillRepo) GetSkill(ctx context.Context, id string) (domain.Skill, error) {
	return r.readSkill(ctx, `SELECT `+skillColumns+` FROM skills WHERE id = ?`, id)
}

// GetSkillByName returns one Skill identity by its stable name.
func (r *skillRepo) GetSkillByName(ctx context.Context, name string) (domain.Skill, error) {
	return r.readSkill(ctx, `SELECT `+skillColumns+` FROM skills WHERE name = ?`, name)
}

// ListSkills returns every Skill identity ordered by name.
func (r *skillRepo) ListSkills(ctx context.Context) ([]domain.Skill, error) {
	rows, err := r.r.read().QueryContext(ctx, `SELECT `+skillColumns+` FROM skills ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list skills: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.Skill, 0, 8)
	for rows.Next() {
		skill, scanErr := scanSkill(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, skill)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate skills: %w", err)
	}
	return items, nil
}

func (r *skillRepo) readSkill(ctx context.Context, query string, args ...any) (domain.Skill, error) {
	skill, err := scanSkill(r.r.read().QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Skill{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.Skill{}, err
	}
	return skill, nil
}

// CreateSkillRevision appends one immutable revision.
func (r *skillRepo) CreateSkillRevision(ctx context.Context, revision domain.SkillRevision) error {
	if err := revision.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	declaration, err := marshalJSON(revision.Declaration, "{}")
	if err != nil {
		return err
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO skill_revisions (`+skillRevisionColumns+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			revision.ID, revision.SkillID, revision.Version, string(revision.Source.Kind),
			revision.Source.Repository, revision.Source.Ref, revision.Source.Path,
			revision.ContentSHA256, declaration, string(revision.InstalledBy.Kind),
			revision.InstalledBy.ID, formatTime(revision.InstalledAt))
		return err
	})
}

// GetSkillRevision returns one revision by id.
func (r *skillRepo) GetSkillRevision(ctx context.Context, id string) (domain.SkillRevision, error) {
	return r.readSkillRevision(ctx, `SELECT `+skillRevisionColumns+` FROM skill_revisions WHERE id = ?`, id)
}

// GetSkillRevisionByVersion returns the newest revision for a version.
func (r *skillRepo) GetSkillRevisionByVersion(ctx context.Context, skillID, version string) (domain.SkillRevision, error) {
	return r.readSkillRevision(ctx, `SELECT `+skillRevisionColumns+` FROM skill_revisions
		WHERE skill_id = ? AND version = ? ORDER BY installed_at DESC, id DESC LIMIT 1`, skillID, version)
}

// ListSkillRevisions returns a Skill's revisions, newest first.
func (r *skillRepo) ListSkillRevisions(ctx context.Context, skillID string) ([]domain.SkillRevision, error) {
	rows, err := r.r.read().QueryContext(ctx, `SELECT `+skillRevisionColumns+` FROM skill_revisions
		WHERE skill_id = ? ORDER BY installed_at DESC, id DESC`, skillID)
	if err != nil {
		return nil, fmt.Errorf("list skill revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.SkillRevision, 0, 4)
	for rows.Next() {
		revision, scanErr := scanSkillRevision(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, revision)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate skill revisions: %w", err)
	}
	return items, nil
}

func (r *skillRepo) readSkillRevision(ctx context.Context, query string, args ...any) (domain.SkillRevision, error) {
	revision, err := scanSkillRevision(r.r.read().QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SkillRevision{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.SkillRevision{}, err
	}
	return revision, nil
}

// UpsertSkillInstall inserts or replaces the row for one scope/target.
func (r *skillRepo) UpsertSkillInstall(ctx context.Context, install domain.SkillInstall) error {
	if err := install.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO skill_installs (`+skillInstallColumns+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (scope, scope_key, skill_id) DO UPDATE SET
				install_path = excluded.install_path,
				revision_id = excluded.revision_id,
				version = excluded.version,
				content_sha256 = excluded.content_sha256,
				pinned = excluded.pinned,
				status = excluded.status,
				installed_at = CASE
					WHEN skill_installs.status = 'uninstalled' THEN excluded.installed_at
					ELSE skill_installs.installed_at
				END,
				updated_at = excluded.updated_at`,
			install.ID, install.SkillID, install.SkillName, string(install.Scope), install.ScopeKey,
			install.InstallPath, install.RevisionID, install.Version, install.ContentSHA256,
			boolToInt(install.Pinned), string(install.Status), formatTime(install.InstalledAt),
			formatTime(install.UpdatedAt))
		return err
	})
}

// GetSkillInstall returns the installation row for one scope/target.
func (r *skillRepo) GetSkillInstall(ctx context.Context, scope domain.SkillInstallScope, scopeKey, skillID string) (domain.SkillInstall, error) {
	install, err := scanSkillInstall(r.r.read().QueryRowContext(ctx,
		`SELECT `+skillInstallColumns+` FROM skill_installs
		  WHERE scope = ? AND scope_key = ? AND skill_id = ?`, string(scope), scopeKey, skillID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SkillInstall{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.SkillInstall{}, err
	}
	return install, nil
}

// ListSkillInstalls returns every installation row of one Skill.
func (r *skillRepo) ListSkillInstalls(ctx context.Context, skillID string) ([]domain.SkillInstall, error) {
	rows, err := r.r.read().QueryContext(ctx, `SELECT `+skillInstallColumns+` FROM skill_installs
		WHERE skill_id = ? ORDER BY updated_at DESC, id DESC`, skillID)
	if err != nil {
		return nil, fmt.Errorf("list skill installs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.SkillInstall, 0, 4)
	for rows.Next() {
		install, scanErr := scanSkillInstall(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, install)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate skill installs: %w", err)
	}
	return items, nil
}

// ListActiveSkillInstalls returns every active installation.
func (r *skillRepo) ListActiveSkillInstalls(ctx context.Context) ([]domain.SkillInstall, error) {
	rows, err := r.r.read().QueryContext(ctx, `SELECT `+skillInstallColumns+` FROM skill_installs
		WHERE status = 'installed' ORDER BY skill_name ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list active skill installs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]domain.SkillInstall, 0, 8)
	for rows.Next() {
		install, scanErr := scanSkillInstall(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, install)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active skill installs: %w", err)
	}
	return items, nil
}

type skillScanner interface {
	Scan(dest ...any) error
}

func scanSkill(row skillScanner) (domain.Skill, error) {
	var (
		skill        domain.Skill
		templateKind string
		createdAt    string
		updatedAt    string
	)
	if err := row.Scan(&skill.ID, &skill.Name, &templateKind, &skill.Description, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Skill{}, sql.ErrNoRows
		}
		return domain.Skill{}, fmt.Errorf("scan skill: %w", err)
	}
	skill.TemplateKind = domain.SkillTemplateKind(templateKind)
	parsedCreated, err := parseTime(createdAt)
	if err != nil {
		return domain.Skill{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedUpdated, err := parseTime(updatedAt)
	if err != nil {
		return domain.Skill{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	skill.CreatedAt = parsedCreated
	skill.UpdatedAt = parsedUpdated
	if err := skill.Validate(); err != nil {
		return domain.Skill{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return skill, nil
}

func scanSkillRevision(row skillScanner) (domain.SkillRevision, error) {
	var (
		revision        domain.SkillRevision
		sourceKind      string
		declaration     string
		installedByKind string
		installedAt     string
	)
	if err := row.Scan(&revision.ID, &revision.SkillID, &revision.Version, &sourceKind,
		&revision.Source.Repository, &revision.Source.Ref, &revision.Source.Path,
		&revision.ContentSHA256, &declaration, &installedByKind, &revision.InstalledBy.ID,
		&installedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.SkillRevision{}, sql.ErrNoRows
		}
		return domain.SkillRevision{}, fmt.Errorf("scan skill revision: %w", err)
	}
	revision.Source.Kind = domain.SkillSourceKind(sourceKind)
	revision.Source.SHA256 = revision.ContentSHA256
	revision.InstalledBy.Kind = domain.PrincipalKind(installedByKind)
	if err := unmarshalJSON(declaration, &revision.Declaration); err != nil {
		return domain.SkillRevision{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedInstalled, err := parseTime(installedAt)
	if err != nil {
		return domain.SkillRevision{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	revision.InstalledAt = parsedInstalled
	if err := revision.Validate(); err != nil {
		return domain.SkillRevision{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return revision, nil
}

func scanSkillInstall(row skillScanner) (domain.SkillInstall, error) {
	var (
		install   domain.SkillInstall
		scope     string
		status    string
		pinned    int
		installed string
		updated   string
	)
	if err := row.Scan(&install.ID, &install.SkillID, &install.SkillName, &scope,
		&install.ScopeKey, &install.InstallPath, &install.RevisionID, &install.Version,
		&install.ContentSHA256, &pinned, &status, &installed, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.SkillInstall{}, sql.ErrNoRows
		}
		return domain.SkillInstall{}, fmt.Errorf("scan skill install: %w", err)
	}
	install.Scope = domain.SkillInstallScope(scope)
	install.Status = domain.SkillInstallStatus(status)
	install.Pinned = pinned != 0
	parsedInstalled, err := parseTime(installed)
	if err != nil {
		return domain.SkillInstall{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	parsedUpdated, err := parseTime(updated)
	if err != nil {
		return domain.SkillInstall{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	install.InstalledAt = parsedInstalled
	install.UpdatedAt = parsedUpdated
	if err := install.Validate(); err != nil {
		return domain.SkillInstall{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return install, nil
}
