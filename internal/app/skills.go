package app

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// SkillService is the instance-level Skill core (Issue #38).
//
// The service keeps one declarative Skill registry shared by every Agent. Installation is
// Owner/Admin-only and audited; invocation is a read that re-authorizes the caller and resolves
// dynamic Resource context under the caller's current grants on every call. A Skill never executes
// anything: the rendered guidance still reaches a host only through the fixed operation catalogue
// and the restricted helper.
type SkillService interface {
	// ListSkills returns the installed, visible Skill copies for one caller.
	ListSkills(ctx context.Context, actor Actor, filter SkillFilter, page PageRequest) (ListResult[SkillInstallView], error)
	// GetSkill returns one installed Skill copy.
	GetSkill(ctx context.Context, actor Actor, name string, filter SkillFilter) (SkillInstallView, error)
	// InstallSkill verifies a GitHub or uploaded bundle, checks the declared permission and
	// capability ceiling and installs the package atomically before recording the audit event.
	InstallSkill(ctx context.Context, actor Actor, input SkillInstallInput) (SkillInstallView, error)
	// UpdateSkill verifies and installs a new revision, refusing a pinned installation.
	UpdateSkill(ctx context.Context, actor Actor, input SkillUpdateInput) (SkillUpdateResult, error)
	// CheckSkillUpdate reports whether the configured source has a newer declaration without
	// changing the installation.
	CheckSkillUpdate(ctx context.Context, actor Actor, name string, filter SkillFilter) (SkillUpdateCheck, error)
	// UninstallSkill detaches an installation and removes its package bytes without touching
	// task rows. Tasks do not bind Skill versions in this Issue; new invocations stop immediately.
	UninstallSkill(ctx context.Context, actor Actor, name string, filter SkillFilter) (SkillUninstallResult, error)
	// InvokeSkill renders the declarative guidance with validated parameters and the subset of
	// dynamic Resource context the caller may currently read.
	InvokeSkill(ctx context.Context, actor Actor, input SkillInvokeInput) (domain.SkillInvocation, error)
	// DownloadSkill returns the canonical bundle bytes a Web or CLI client can install later.
	DownloadSkill(ctx context.Context, actor Actor, name string, filter SkillFilter) (SkillDownload, error)
	// ClientPackage renders the declarative package for one supported client. Web downloads it
	// and the CLI writes it into the selected local client directory.
	ClientPackage(ctx context.Context, actor Actor, name string, filter SkillFilter, client string) (SkillClientPackage, error)
}

// SkillFilter selects one installation scope. An empty Scope defaults to the global scope.
type SkillFilter struct {
	Scope    domain.SkillInstallScope
	ScopeKey string
}

// SkillInstallInput is one verified installation request.
//
// Source.Kind selects the distribution path: a configured GitHub source or a bundle already
// downloaded by Web/CLI. ExpectedSHA256 is mandatory for a GitHub fetch and optional for a bundle;
// when set it is compared with the exact bytes that will be installed. Only the local CLI
// may set InstallPath. Other callers use the server-managed slot.
type SkillInstallInput struct {
	Source         domain.SkillSource
	Bundle         []byte
	ExpectedSHA256 string
	Scope          domain.SkillInstallScope
	ScopeKey       string
	InstallPath    string
	Pinned         bool
}

// SkillUpdateInput is one verified update request.
//
// Pinned nil keeps the current lock; a non-nil value sets or clears it as part of the update.
type SkillUpdateInput struct {
	Name           string
	Scope          domain.SkillInstallScope
	ScopeKey       string
	Source         domain.SkillSource
	Bundle         []byte
	ExpectedSHA256 string
	Pinned         *bool
}

// SkillUpdateCheck reports the source's available version without installing it.
type SkillUpdateCheck struct {
	Name             string
	Scope            domain.SkillInstallScope
	ScopeKey         string
	CurrentVersion   string
	CurrentSHA256    string
	AvailableVersion string
	AvailableSHA256  string
	UpdateAvailable  bool
	Pinned           bool
	Source           domain.SkillSource
}

// SkillInstallView is one Skill identity, revision and installation.
type SkillInstallView struct {
	Skill    domain.Skill
	Install  domain.SkillInstall
	Revision domain.SkillRevision
}

// SkillUpdateResult reports whether an update changed the installed revision.
type SkillUpdateResult struct {
	Skill           SkillInstallView
	Updated         bool
	PreviousVersion string
}

// SkillUninstallResult reports the uninstalled Skill view.
type SkillUninstallResult struct {
	Skill SkillInstallView
}

// SkillInvokeInput is one Skill invocation request.
type SkillInvokeInput struct {
	Name       string
	Scope      domain.SkillInstallScope
	ScopeKey   string
	Parameters map[string]string
}

// SkillDownload is the canonical bundle a Web or CLI client can persist and install.
type SkillDownload struct {
	Name          string
	Version       string
	Source        domain.SkillSource
	ContentSHA256 string
	BundleSHA256  string
	Filename      string
	Bytes         []byte
}

// SkillClientPackage is one rendered client directory. The files are relative to the package
// directory and contain no credential.
type SkillClientPackage struct {
	Client  string
	Name    string
	Version string
	Files   map[string]string
}
