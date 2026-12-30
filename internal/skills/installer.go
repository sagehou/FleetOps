package skills

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

const (
	currentPointerName = "current.json"
	backupPointerName  = "current.json.bak"
	versionsDirName    = "versions"
)

// Installer performs the atomic filesystem half of a Skill installation.
//
// A live package is replaced by writing a complete version directory and then atomically
// renaming a pointer file. The previous pointer and version directory are retained until the
// caller commits the database change; a failed commit restores them. CommitHook exists only as a
// deterministic fault-injection seam for tests.
type Installer struct {
	CommitHook func() error
}

// InstallOptions is one atomic package write.
type InstallOptions struct {
	BaseDir       string
	Version       string
	ContentSHA256 string
	RevisionID    string
	Declaration   domain.SkillDeclaration
	Now           time.Time
}

// InstallOutcome is the rollback handle of one package write.
type InstallOutcome struct {
	BaseDir         string
	VersionDir      string
	CurrentPath     string
	PreviousPointer []byte
	HadPrevious     bool
	CreatedVersion  bool
}

type installPointer struct {
	Schema        string    `json:"schema"`
	Skill         string    `json:"skill"`
	Version       string    `json:"version"`
	ContentSHA256 string    `json:"content_sha256"`
	RevisionID    string    `json:"revision_id"`
	InstalledAt   time.Time `json:"installed_at"`
}

// Apply writes one declarative package and atomically publishes its pointer.
func (i *Installer) Apply(options InstallOptions) (InstallOutcome, error) {
	if options.BaseDir == "" || !filepath.IsAbs(options.BaseDir) {
		return InstallOutcome{}, fmt.Errorf("%w: a skill install path must be absolute", domain.ErrSkillDeclaration)
	}
	base := filepath.Clean(options.BaseDir)
	if base == string(filepath.Separator) {
		return InstallOutcome{}, fmt.Errorf("%w: the filesystem root is not a skill install path", domain.ErrSkillDeclaration)
	}
	if err := domain.ValidateSkillVersion(options.Version); err != nil {
		return InstallOutcome{}, err
	}
	if err := domain.ValidateSkillSHA256(options.ContentSHA256); err != nil {
		return InstallOutcome{}, err
	}
	if options.RevisionID == "" {
		return InstallOutcome{}, fmt.Errorf("%w: a revision id is required", domain.ErrSkillDeclaration)
	}
	if err := options.Declaration.Validate(); err != nil {
		return InstallOutcome{}, err
	}
	if err := os.MkdirAll(filepath.Join(base, versionsDirName), 0o700); err != nil {
		return InstallOutcome{}, fmt.Errorf("create skill install directory: %w", err)
	}
	versionDir := filepath.Join(base, versionsDirName, options.Version+"-"+options.ContentSHA256[:12])
	outcome := InstallOutcome{
		BaseDir:     base,
		VersionDir:  versionDir,
		CurrentPath: filepath.Join(base, currentPointerName),
	}
	if info, err := os.Lstat(versionDir); errors.Is(err, os.ErrNotExist) {
		stage, stageErr := os.MkdirTemp(base, ".staging-")
		if stageErr != nil {
			return InstallOutcome{}, fmt.Errorf("create skill staging directory: %w", stageErr)
		}
		if writeErr := writeBundleTree(stage, options.Declaration.Files); writeErr != nil {
			_ = os.RemoveAll(stage)
			return InstallOutcome{}, writeErr
		}
		if renameErr := os.Rename(stage, versionDir); renameErr != nil {
			_ = os.RemoveAll(stage)
			return InstallOutcome{}, fmt.Errorf("publish skill version directory: %w", renameErr)
		}
		outcome.CreatedVersion = true
		if syncErr := syncDir(filepath.Join(base, versionsDirName)); syncErr != nil {
			_ = os.RemoveAll(versionDir)
			return InstallOutcome{}, syncErr
		}
	} else if err != nil {
		return InstallOutcome{}, fmt.Errorf("inspect skill version directory: %w", err)
	} else if !info.IsDir() {
		return InstallOutcome{}, errors.New("refuse a non-directory skill revision")
	}
	pointer, err := json.Marshal(installPointer{
		Schema: domain.SkillSchemaV1, Skill: options.Declaration.Name, Version: options.Version,
		ContentSHA256: options.ContentSHA256, RevisionID: options.RevisionID,
		InstalledAt: options.Now.UTC(),
	})
	if err != nil {
		i.removeCreatedVersion(outcome)
		return InstallOutcome{}, fmt.Errorf("encode skill pointer: %w", err)
	}
	if previous, readErr := os.ReadFile(outcome.CurrentPath); readErr == nil {
		outcome.PreviousPointer = previous
		outcome.HadPrevious = true
	} else if !errors.Is(readErr, os.ErrNotExist) {
		i.removeCreatedVersion(outcome)
		return InstallOutcome{}, fmt.Errorf("read current skill pointer: %w", readErr)
	}
	if outcome.HadPrevious {
		if err := writeFileAtomic(filepath.Join(base, backupPointerName), outcome.PreviousPointer); err != nil {
			i.removeCreatedVersion(outcome)
			return InstallOutcome{}, err
		}
	}
	if err := writeFileAtomic(outcome.CurrentPath, pointer); err != nil {
		i.removeCreatedVersion(outcome)
		return InstallOutcome{}, err
	}
	if err := syncDir(base); err != nil {
		_ = i.rollbackOutcome(outcome)
		return InstallOutcome{}, err
	}
	if i.CommitHook != nil {
		if err := i.CommitHook(); err != nil {
			_ = i.rollbackOutcome(outcome)
			return InstallOutcome{}, fmt.Errorf("skill install commit failed: %w", err)
		}
	}
	return outcome, nil
}

// Commit removes the previous-pointer backup after the database change committed.
func (i *Installer) Commit(outcome InstallOutcome) error {
	if outcome.BaseDir == "" {
		return nil
	}
	if err := os.Remove(filepath.Join(outcome.BaseDir, backupPointerName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove skill pointer backup: %w", err)
	}
	return nil
}

// Rollback restores the previous pointer and removes a newly created version directory.
func (i *Installer) Rollback(outcome InstallOutcome) error {
	return i.rollbackOutcome(outcome)
}

// Uninstall detaches the live pointer and optionally removes retained versions.
func (i *Installer) Uninstall(baseDir string, keepVersions bool) error {
	if baseDir == "" || !filepath.IsAbs(baseDir) {
		return fmt.Errorf("%w: a skill install path must be absolute", domain.ErrSkillDeclaration)
	}
	base := filepath.Clean(baseDir)
	for _, name := range []string{currentPointerName, backupPointerName} {
		path := filepath.Join(base, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect skill pointer: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refuse to remove a non-regular skill pointer")
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove skill pointer: %w", err)
		}
	}
	if !keepVersions {
		if err := os.RemoveAll(filepath.Join(base, versionsDirName)); err != nil {
			return fmt.Errorf("remove skill versions: %w", err)
		}
	}
	return syncDir(base)
}

// UninstallOutcome is the rollback handle of one detached installation.
type UninstallOutcome struct {
	BaseDir      string
	PointerPath  string
	DetachedPath string
	VersionsDir  string
	HadPointer   bool
}

// Detach removes the live pointer from service without deleting the retained versions or backup.
// The caller restores it with RollbackUninstall when the database change fails, or finalizes it
// with CompleteUninstall.
func (i *Installer) Detach(baseDir string) (UninstallOutcome, error) {
	if baseDir == "" || !filepath.IsAbs(baseDir) {
		return UninstallOutcome{}, fmt.Errorf("%w: a skill install path must be absolute", domain.ErrSkillDeclaration)
	}
	base := filepath.Clean(baseDir)
	outcome := UninstallOutcome{
		BaseDir: base, PointerPath: filepath.Join(base, currentPointerName),
		DetachedPath: filepath.Join(base, currentPointerName+".uninstalled"),
		VersionsDir:  filepath.Join(base, versionsDirName),
	}
	info, err := os.Lstat(outcome.PointerPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return UninstallOutcome{}, fmt.Errorf("inspect skill pointer: %w", err)
	}
	if err == nil {
		if !info.Mode().IsRegular() {
			return UninstallOutcome{}, errors.New("refuse to detach a non-regular skill pointer")
		}
		if err := os.Rename(outcome.PointerPath, outcome.DetachedPath); err != nil {
			return UninstallOutcome{}, fmt.Errorf("detach skill pointer: %w", err)
		}
		outcome.HadPointer = true
	}
	if err := syncDir(base); err != nil {
		return outcome, err
	}
	return outcome, nil
}

// RollbackUninstall restores the detached live pointer.
func (i *Installer) RollbackUninstall(outcome UninstallOutcome) error {
	if !outcome.HadPointer {
		return nil
	}
	if err := os.Rename(outcome.DetachedPath, outcome.PointerPath); err != nil {
		return fmt.Errorf("restore skill pointer: %w", err)
	}
	return syncDir(outcome.BaseDir)
}

// CompleteUninstall removes the detached pointer and either keeps or removes version bytes.
func (i *Installer) CompleteUninstall(outcome UninstallOutcome, keepVersions bool) error {
	for _, path := range []string{outcome.DetachedPath, filepath.Join(outcome.BaseDir, backupPointerName)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove skill pointer: %w", err)
		}
	}
	if !keepVersions {
		if err := os.RemoveAll(outcome.VersionsDir); err != nil {
			return fmt.Errorf("remove skill versions: %w", err)
		}
	}
	return syncDir(outcome.BaseDir)
}

func (i *Installer) rollbackOutcome(outcome InstallOutcome) error {
	var failures []error
	if outcome.HadPrevious {
		if err := writeFileAtomic(outcome.CurrentPath, outcome.PreviousPointer); err != nil {
			failures = append(failures, err)
		}
	} else if err := os.Remove(outcome.CurrentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		failures = append(failures, fmt.Errorf("remove uninstalled pointer: %w", err))
	}
	if outcome.CreatedVersion {
		if err := os.RemoveAll(outcome.VersionDir); err != nil {
			failures = append(failures, fmt.Errorf("remove new skill version: %w", err))
		}
	}
	return errors.Join(failures...)
}

func (i *Installer) removeCreatedVersion(outcome InstallOutcome) {
	if outcome.CreatedVersion {
		_ = os.RemoveAll(outcome.VersionDir)
	}
}

func writeBundleTree(root string, files map[string]string) error {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, relative := range paths {
		if err := domain.ValidateSkillSafePath(relative); err != nil {
			return err
		}
		target := filepath.Join(root, filepath.FromSlash(relative))
		if err := ensureWithin(root, target); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return fmt.Errorf("create skill file directory: %w", err)
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("create skill file: %w", err)
		}
		if _, err := file.WriteString(files[relative]); err != nil {
			_ = file.Close()
			return fmt.Errorf("write skill file: %w", err)
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			return fmt.Errorf("sync skill file: %w", err)
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close skill file: %w", err)
		}
	}
	return syncTree(root)
}

func ensureWithin(root, target string) error {
	relative, err := filepath.Rel(root, target)
	if err != nil {
		return fmt.Errorf("resolve skill file path: %w", err)
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: a skill file escapes the install directory", domain.ErrSkillDeclaration)
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create pointer directory: %w", err)
	}
	file, err := os.CreateTemp(directory, ".skill-pointer-")
	if err != nil {
		return fmt.Errorf("create temporary skill pointer: %w", err)
	}
	temporary := file.Name()
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(temporary)
	}
	if err := file.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("protect skill pointer: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write skill pointer: %w", err)
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync skill pointer: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("close skill pointer: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("publish skill pointer: %w", err)
	}
	return syncDir(directory)
}

func syncTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		return syncDir(path)
	})
}

func syncDir(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open directory for sync: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}
