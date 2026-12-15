package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	controlskills "github.com/sagehou/FleetOps/internal/skills"
)

const skillsUsage = "usage: fleetopsctl [--data-dir <dir>] skills list|get|install|update|uninstall|check-update|download|clients"

// runSkills implements the local Skill management command group. It opens the same SQLite store
// and calls the same application service the Web routes use, so install/update/uninstall rules,
// source verification, `skills.manage`, scope checks and audit cannot drift between adapters.
func runSkills(args []string, dataDir string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(skillsUsage)
	}
	verb := args[0]
	flags := skillFlags{scope: string(domain.SkillInstallScopeGlobal), pinned: true}
	fs := flag.NewFlagSet("skills "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	flags.register(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("--data-dir is required")
	}
	ctx := context.Background()
	store, service, err := openLocalSkillService(ctx, dataDir, flags.githubBaseURL, flags.githubSource)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	actor := localSkillActor()

	switch verb {
	case "list", "ls":
		result, listErr := service.ListSkills(ctx, actor, app.SkillFilter{Scope: domain.SkillInstallScope(flags.scope), ScopeKey: flags.scopeKey}, app.PageRequest{Limit: flags.limit})
		if listErr != nil {
			return listErr
		}
		return writeSkillJSON(stdout, skillListJSON(result))
	case "get", "show":
		if strings.TrimSpace(flags.name) == "" {
			return errors.New("--name is required")
		}
		view, getErr := service.GetSkill(ctx, actor, flags.name, skillFilter(flags))
		if getErr != nil {
			return getErr
		}
		return writeSkillJSON(stdout, skillViewJSON(view))
	case "install":
		input, inputErr := flags.installInput()
		if inputErr != nil {
			return inputErr
		}
		view, installErr := service.InstallSkill(ctx, actor, input)
		if installErr != nil {
			return installErr
		}
		packageInfo, packageErr := flags.writeClientPackage(ctx, service, view)
		if packageErr != nil {
			return packageErr
		}
		if packageInfo != nil {
			return writeSkillJSON(stdout, map[string]any{"skill": skillViewJSON(view), "client_package": packageInfo})
		}
		return writeSkillJSON(stdout, skillViewJSON(view))
	case "update":
		if strings.TrimSpace(flags.name) == "" {
			return errors.New("--name is required")
		}
		input, inputErr := flags.updateInput()
		if inputErr != nil {
			return inputErr
		}
		result, updateErr := service.UpdateSkill(ctx, actor, input)
		if updateErr != nil {
			return updateErr
		}
		packageInfo, packageErr := flags.writeClientPackage(ctx, service, result.Skill)
		if packageErr != nil {
			return packageErr
		}
		if packageInfo != nil {
			return writeSkillJSON(stdout, map[string]any{"skill": skillUpdateJSON(result), "client_package": packageInfo})
		}
		return writeSkillJSON(stdout, skillUpdateJSON(result))
	case "uninstall", "remove", "rm":
		if strings.TrimSpace(flags.name) == "" {
			return errors.New("--name is required")
		}
		result, uninstallErr := service.UninstallSkill(ctx, actor, flags.name, skillFilter(flags))
		if uninstallErr != nil {
			return uninstallErr
		}
		if strings.TrimSpace(flags.clientPath) != "" {
			if err := controlskills.RemoveClientPackage(flags.clientPath); err != nil {
				return err
			}
		}
		return writeSkillJSON(stdout, map[string]any{"skill": skillViewJSON(result.Skill)})
	case "check-update", "check":
		if strings.TrimSpace(flags.name) == "" {
			return errors.New("--name is required")
		}
		check, checkErr := service.CheckSkillUpdate(ctx, actor, flags.name, skillFilter(flags))
		if checkErr != nil {
			return checkErr
		}
		return writeSkillJSON(stdout, skillCheckJSON(check))
	case "download":
		if strings.TrimSpace(flags.name) == "" {
			return errors.New("--name is required")
		}
		download, downloadErr := service.DownloadSkill(ctx, actor, flags.name, skillFilter(flags))
		if downloadErr != nil {
			return downloadErr
		}
		out := strings.TrimSpace(flags.out)
		if out == "" {
			out = download.Filename
		}
		if err := os.WriteFile(out, download.Bytes, 0o600); err != nil {
			return fmt.Errorf("write skill bundle: %w", err)
		}
		return writeSkillJSON(stdout, map[string]any{
			"name": download.Name, "version": download.Version, "path": out,
			"content_sha256": download.ContentSHA256, "bundle_sha256": download.BundleSHA256,
			"bytes": len(download.Bytes),
		})
	case "clients":
		home, homeErr := skillsHome(flags.home)
		if homeErr != nil {
			return homeErr
		}
		detections, detectErr := controlskills.DetectClients(home)
		if detectErr != nil {
			return detectErr
		}
		return writeSkillJSON(stdout, map[string]any{"home": home, "clients": detections})
	default:
		return fmt.Errorf("unknown skills command %q", verb)
	}
}

type skillFlags struct {
	name          string
	scope         string
	scopeKey      string
	bundleFile    string
	repository    string
	ref           string
	path          string
	sha256        string
	installPath   string
	client        string
	clientPath    string
	projectPath   string
	home          string
	githubSource  string
	githubBaseURL string
	out           string
	limit         int
	pinned        bool
	unpin         bool
}

func (f *skillFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.name, "name", "", "Skill name for update, uninstall, check-update, get or download")
	fs.StringVar(&f.scope, "scope", f.scope, "installation scope: global or project")
	fs.StringVar(&f.scopeKey, "scope-key", "", "project key when --scope=project")
	fs.StringVar(&f.bundleFile, "bundle-file", "", "read a downloaded Skill bundle from this file")
	fs.StringVar(&f.repository, "repository", "", "GitHub repository owner/name for a GitHub install")
	fs.StringVar(&f.ref, "ref", "", "fixed GitHub commit SHA or refs/tags/... ref")
	fs.StringVar(&f.path, "path", "", "relative declaration path inside the repository")
	fs.StringVar(&f.sha256, "sha256", "", "expected content SHA-256 for a GitHub install")
	fs.StringVar(&f.installPath, "install-path", "", "explicit server-side package path (advanced)")
	fs.StringVar(&f.client, "client", "", "also render a client package: codex, hermes, openhands or custom")
	fs.StringVar(&f.clientPath, "client-path", "", "exact local package directory; otherwise use the client default")
	fs.StringVar(&f.projectPath, "project-path", "", "project root for a project-scoped client package")
	fs.StringVar(&f.home, "home", "", "home directory used for client detection and default paths")
	fs.StringVar(&f.githubSource, "github-source", "", "comma-separated trusted GitHub sources: owner/repo@ref")
	fs.StringVar(&f.githubBaseURL, "github-base-url", controlskills.DefaultGitHubBaseURL, "fixed GitHub raw-content base URL")
	fs.StringVar(&f.out, "out", "", "download output path (default: <name>-<version>.skill.json)")
	fs.IntVar(&f.limit, "limit", 50, "Skill list page size")
	fs.BoolVar(&f.pinned, "pinned", true, "pin the installed version against automatic updates")
	fs.BoolVar(&f.unpin, "unpin", false, "allow an update of a pinned installation")
}

func (f skillFlags) installInput() (app.SkillInstallInput, error) {
	source, bundle, expected, err := f.source()
	if err != nil {
		return app.SkillInstallInput{}, err
	}
	return app.SkillInstallInput{
		Source: source, Bundle: bundle, ExpectedSHA256: expected,
		Scope: domain.SkillInstallScope(f.scope), ScopeKey: f.scopeKey,
		InstallPath: f.installPath, Pinned: f.pinned,
	}, nil
}

func (f skillFlags) updateInput() (app.SkillUpdateInput, error) {
	source, bundle, expected, err := f.source()
	if err != nil {
		return app.SkillUpdateInput{}, err
	}
	input := app.SkillUpdateInput{
		Name: f.name, Source: source, Bundle: bundle, ExpectedSHA256: expected,
		Scope: domain.SkillInstallScope(f.scope), ScopeKey: f.scopeKey,
	}
	if f.unpin {
		unpinned := false
		input.Pinned = &unpinned
	}
	return input, nil
}

func (f skillFlags) source() (domain.SkillSource, []byte, string, error) {
	if strings.TrimSpace(f.bundleFile) != "" {
		data, err := os.ReadFile(f.bundleFile)
		if err != nil {
			return domain.SkillSource{}, nil, "", fmt.Errorf("read Skill bundle: %w", err)
		}
		return domain.SkillSource{Kind: domain.SkillSourceBundle, SHA256: f.sha256}, data, f.sha256, nil
	}
	if strings.TrimSpace(f.repository) == "" || strings.TrimSpace(f.ref) == "" || strings.TrimSpace(f.path) == "" {
		return domain.SkillSource{}, nil, "", errors.New("provide --bundle-file or --repository, --ref and --path")
	}
	if strings.TrimSpace(f.sha256) == "" {
		return domain.SkillSource{}, nil, "", errors.New("--sha256 is required for a GitHub install")
	}
	return domain.SkillSource{
		Kind: domain.SkillSourceGitHub, Repository: f.repository, Ref: f.ref, Path: f.path,
		SHA256: f.sha256,
	}, nil, f.sha256, nil
}

func (f skillFlags) writeClientPackage(ctx context.Context, service app.SkillService, view app.SkillInstallView) (map[string]any, error) {
	if strings.TrimSpace(f.client) == "" {
		return nil, nil
	}
	kind := controlskills.ClientKind(strings.TrimSpace(f.client))
	if err := controlskills.ValidateClient(kind); err != nil {
		return nil, err
	}
	home, err := skillsHome(f.home)
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(f.clientPath)
	if target == "" {
		root, pathErr := controlskills.ResolveClientInstallPath(home, f.projectPath,
			domain.SkillInstallScope(f.scope), kind, "")
		if pathErr != nil {
			return nil, pathErr
		}
		target = filepath.Join(root, view.Skill.Name)
	}
	pkg, err := service.ClientPackage(ctx, localSkillActor(), view.Skill.Name, skillFilter(f), string(kind))
	if err != nil {
		return nil, err
	}
	if err := controlskills.WriteClientPackage(target, pkg.Files); err != nil {
		return nil, err
	}
	return map[string]any{
		"client": pkg.Client, "name": pkg.Name, "version": pkg.Version, "path": target,
		"files": len(pkg.Files),
	}, nil
}

func skillFilter(f skillFlags) app.SkillFilter {
	return app.SkillFilter{Scope: domain.SkillInstallScope(f.scope), ScopeKey: f.scopeKey}
}

func skillsHome(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return filepath.Abs(override)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return home, nil
}

func localSkillActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "fleetopsctl-local"},
		Role:        domain.RoleOwner,
		Permissions: domain.PermissionsForRole(domain.RoleOwner),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportCLI,
	}
}

func openLocalSkillService(ctx context.Context, dataDir, githubBaseURL, githubSources string) (*sqlitestore.Store, *controlskills.Service, error) {
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve data directory: %w", err)
	}
	paths, err := localMaintenancePaths(absolute)
	if err != nil {
		return nil, nil, err
	}
	store, err := openLocalStore(ctx, paths)
	if err != nil {
		return nil, nil, err
	}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	if err != nil {
		_ = store.Close()
		return nil, nil, fmt.Errorf("build local Skill audit writer: %w", err)
	}
	trusted, err := controlskills.ParseGitHubTrustedSources(githubSources)
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	service, err := controlskills.New(controlskills.Config{
		Store: store, AuditTx: audit, InstallRoot: filepath.Join(absolute, "skills"),
		GitHub: controlskills.GitHubConfig{
			BaseURL: githubBaseURL, Trusted: trusted, AllowLoopbackHTTP: true,
		},
	})
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	return store, service, nil
}

func skillViewJSON(view app.SkillInstallView) map[string]any {
	return map[string]any{
		"name": view.Skill.Name, "version": view.Install.Version, "description": view.Skill.Description,
		"template_kind": string(view.Skill.TemplateKind), "source": view.Revision.Source,
		"content_sha256": view.Install.ContentSHA256, "scope": string(view.Install.Scope),
		"scope_key": view.Install.ScopeKey, "pinned": view.Install.Pinned,
		"parameters":            view.Revision.Declaration.Parameters,
		"required_permissions":  view.Revision.Declaration.RequiredPermissions,
		"required_capabilities": view.Revision.Declaration.RequiredCapabilities,
		"installed_at":          view.Install.InstalledAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
}

func skillListJSON(result app.ListResult[app.SkillInstallView]) map[string]any {
	items := make([]map[string]any, 0, len(result.Items))
	for _, view := range result.Items {
		items = append(items, skillViewJSON(view))
	}
	return map[string]any{"items": items, "next_cursor": result.Page.NextCursor, "has_more": result.Page.HasMore}
}

func skillUpdateJSON(result app.SkillUpdateResult) map[string]any {
	return map[string]any{
		"skill": skillViewJSON(result.Skill), "updated": result.Updated,
		"previous_version": result.PreviousVersion,
	}
}

func skillCheckJSON(check app.SkillUpdateCheck) map[string]any {
	return map[string]any{
		"name": check.Name, "scope": string(check.Scope), "scope_key": check.ScopeKey,
		"current_version": check.CurrentVersion, "current_sha256": check.CurrentSHA256,
		"available_version": check.AvailableVersion, "available_sha256": check.AvailableSHA256,
		"update_available": check.UpdateAvailable, "pinned": check.Pinned, "source": check.Source,
	}
}

func writeSkillJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
