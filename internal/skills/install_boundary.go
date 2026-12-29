package skills

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// A saved location is historical data, not permission to write there. Derive the
// managed slot from the requested identity independently of the stored path.
func (s *Service) checkInstallLocation(ctx context.Context, actor app.Actor, action, name string,
	scope domain.SkillInstallScope, scopeKey string, install domain.SkillInstall) error {
	expected, err := s.resolveInstallBase(scope, scopeKey, name, "")
	path := install.InstallPath
	allowed := path == expected
	if !allowed && actor.Transport == domain.TransportCLI {
		// A custom directory cannot claim another managed slot or an ancestor
		// of the managed tree. Fail closed if the paths cannot be compared.
		down, downErr := filepath.Rel(s.installRoot, path)
		up, upErr := filepath.Rel(path, s.installRoot)
		allowed = downErr == nil && upErr == nil && !filepath.IsLocal(down) && !filepath.IsLocal(up)
	}
	if err != nil || !allowed || !safeInstallLocation(install) {
		return s.denyInstallLocation(ctx, actor, action, name)
	}
	return nil
}

func (s *Service) denyInstallLocation(ctx context.Context, actor app.Actor, action, name string) error {
	const reason = "skill_install_location_denied"
	s.recordDenial(ctx, actor, name, reason)
	s.recordSkillRefusal(ctx, actor, action, name, domain.AuditOutcomeDenied, map[string]any{"skill": name}, reason)
	return app.NewAuthError(app.AuthCodePermissionDenied, "the Skill installation location is not permitted")
}

// Check parents before children so Lstat never traverses a known link. The root
// and its parents must remain under trusted control throughout the operation.
func safeInstallLocation(install domain.SkillInstall) bool {
	path := install.InstallPath
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path ||
		domain.ValidateSkillVersion(install.Version) != nil || domain.ValidateSkillSHA256(install.ContentSHA256) != nil {
		return false
	}
	revision := filepath.Join(path, versionsDirName, install.Version+"-"+install.ContentSHA256[:12])
	var dirs []string
	for dir := revision; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		info, err := os.Lstat(dirs[i])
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
