package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Skill storage (Issue #38).
//
// The instance-level Skill core is a small aggregate: one logical identity, immutable declaration
// revisions and one installation row per scope/target. The repository is deliberately not a
// generic document store; every method speaks in domain records, so a schema change cannot quietly
// change the declaration or permission boundary.

// SkillRepository stores the instance-level Skill registry.
type SkillRepository interface {
	// CreateSkill inserts one Skill identity.
	CreateSkill(ctx context.Context, skill domain.Skill) error
	// UpdateSkill updates the mutable identity metadata (description and template kind).
	UpdateSkill(ctx context.Context, skill domain.Skill) error
	// GetSkill returns one Skill by id.
	GetSkill(ctx context.Context, id string) (domain.Skill, error)
	// GetSkillByName returns one Skill by its stable name.
	GetSkillByName(ctx context.Context, name string) (domain.Skill, error)
	// ListSkills returns every Skill identity ordered by name.
	ListSkills(ctx context.Context) ([]domain.Skill, error)

	// CreateSkillRevision appends one immutable declaration revision.
	CreateSkillRevision(ctx context.Context, revision domain.SkillRevision) error
	// GetSkillRevision returns one revision by id.
	GetSkillRevision(ctx context.Context, id string) (domain.SkillRevision, error)
	// GetSkillRevisionByVersion returns the newest revision for one version.
	GetSkillRevisionByVersion(ctx context.Context, skillID, version string) (domain.SkillRevision, error)
	// ListSkillRevisions returns a Skill's revisions, newest first.
	ListSkillRevisions(ctx context.Context, skillID string) ([]domain.SkillRevision, error)

	// UpsertSkillInstall inserts or replaces the row for one scope/target.
	UpsertSkillInstall(ctx context.Context, install domain.SkillInstall) error
	// GetSkillInstall returns the row for one scope/target, including an uninstalled row.
	GetSkillInstall(ctx context.Context, scope domain.SkillInstallScope, scopeKey, skillID string) (domain.SkillInstall, error)
	// ListSkillInstalls returns every installation row of one Skill.
	ListSkillInstalls(ctx context.Context, skillID string) ([]domain.SkillInstall, error)
	// ListActiveSkillInstalls returns every active installation ordered by Skill name.
	ListActiveSkillInstalls(ctx context.Context) ([]domain.SkillInstall, error)
}
