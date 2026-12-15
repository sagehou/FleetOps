package skills

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// WriteClientPackage atomically publishes one rendered client package directory.
//
// The CLI calls this after it has installed the Skill through the Control Plane service. The
// package is staged beside the target, the previous directory is retained as a backup, and a
// failed rename restores it. The target is an exact package directory, not a parent.
func WriteClientPackage(target string, files map[string]string) error {
	if target == "" || !filepath.IsAbs(target) {
		return fmt.Errorf("%w: a client package path must be absolute", domain.ErrSkillDeclaration)
	}
	clean := filepath.Clean(target)
	if clean == string(filepath.Separator) {
		return fmt.Errorf("%w: the filesystem root is not a client package path", domain.ErrSkillDeclaration)
	}
	if info, err := os.Lstat(clean); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("refuse to replace a non-directory client package")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect client package: %w", err)
	}
	parent := filepath.Dir(clean)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create client package parent: %w", err)
	}
	stage, err := os.MkdirTemp(parent, ".skill-client-")
	if err != nil {
		return fmt.Errorf("create client package staging directory: %w", err)
	}
	if err := writeBundleTree(stage, files); err != nil {
		_ = os.RemoveAll(stage)
		return err
	}
	targetExisted := false
	backup := ""
	if _, err := os.Lstat(clean); err == nil {
		targetExisted = true
		backup = clean + ".backup-" + time.Now().UTC().Format("20060102150405.000000000")
		if err := os.Rename(clean, backup); err != nil {
			_ = os.RemoveAll(stage)
			return fmt.Errorf("back up client package: %w", err)
		}
	}
	if err := os.Rename(stage, clean); err != nil {
		_ = os.RemoveAll(stage)
		if targetExisted {
			_ = os.Rename(backup, clean)
		}
		return fmt.Errorf("publish client package: %w", err)
	}
	if targetExisted {
		_ = os.RemoveAll(backup)
	}
	return syncDir(parent)
}

// RemoveClientPackage removes one exact client package directory without touching its parent.
func RemoveClientPackage(target string) error {
	if target == "" || !filepath.IsAbs(target) {
		return fmt.Errorf("%w: a client package path must be absolute", domain.ErrSkillDeclaration)
	}
	clean := filepath.Clean(target)
	if clean == string(filepath.Separator) {
		return fmt.Errorf("%w: the filesystem root is not a client package path", domain.ErrSkillDeclaration)
	}
	info, err := os.Lstat(clean)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect client package: %w", err)
	}
	if !info.IsDir() {
		return errors.New("refuse to remove a non-directory client package")
	}
	trash := clean + ".removed-" + time.Now().UTC().Format("20060102150405.000000000")
	if err := os.Rename(clean, trash); err != nil {
		return fmt.Errorf("detach client package: %w", err)
	}
	if err := os.RemoveAll(trash); err != nil {
		_ = os.Rename(trash, clean)
		return fmt.Errorf("remove client package: %w", err)
	}
	return syncDir(filepath.Dir(clean))
}
