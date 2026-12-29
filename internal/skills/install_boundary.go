package skills

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// A saved location is historical data, not permission to write there. Only the
// local CLI selects custom paths. Other callers must match the exact slot, even
// if a different location is under the same installation root.
func (s *Service) checkInstallLocation(ctx context.Context, actor app.Actor, action, name string,
	scope domain.SkillInstallScope, scopeKey, path string) error {
	if actor.Transport == domain.TransportCLI {
		return nil
	}
	expected, err := s.resolveInstallBase(scope, scopeKey, name, "")
	if err != nil || path != expected || !s.managedLocationSafe(expected) {
		return s.denyInstallLocation(ctx, actor, action, name)
	}
	return nil
}

func (s *Service) denyInstallLocation(ctx context.Context, actor app.Actor, action, name string) error {
	const reason = "skill_install_location_denied"
	s.recordDenial(ctx, actor, name, reason)
	s.recordSkillRefusal(ctx, actor, action, name, domain.AuditOutcomeDenied, map[string]any{"skill": name}, reason)
	return app.NewAuthError(app.AuthCodePermissionDenied, "the Skill installation location is not managed by this server")
}

// Inspect existing components without following links. The configured root and
// its parents must be controlled by the service account throughout the operation.
func (s *Service) managedLocationSafe(path string) bool {
	relative, err := filepath.Rel(s.installRoot, path)
	if err != nil || !filepath.IsLocal(relative) {
		return false
	}
	base := s.installRoot
	parts := append([]string{""}, strings.Split(relative, string(filepath.Separator))...)
	for _, part := range append(parts, versionsDirName) {
		base = filepath.Join(base, part)
		info, err := os.Lstat(base)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || !info.IsDir()) {
			return false
		}
	}
	for _, file := range []string{currentPointerName, backupPointerName, currentPointerName + ".uninstalled"} {
		info, err := os.Lstat(filepath.Join(path, file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}
