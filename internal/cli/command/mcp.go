package command

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/mcpclient"
)

// mcpConfigFlags are the options every `fleetopsctl mcp config` verb accepts.
//
// One declaration is shared by generate/install/update so the two entry points (Web and CLI)
// cannot drift in which values they require: the CLI validates through the same generator.
type mcpConfigFlags struct {
	alias           string
	profile         string
	endpoint        string
	issuer          string
	auth            string
	credentialRef   string
	contractVersion string
	configPath      string
	scopes          stringList
	force           bool
	secretStdin     bool
	secretFile      string
	statePath       string
	secretDir       string
	secretBackend   string
}

// register declares the flags on one command's flag set.
func (f *mcpConfigFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.alias, "alias", "", "name of this FleetOps instance inside the client configuration")
	fs.StringVar(&f.profile, "profile", "", "client profile: codex, hermes, openhands, claude_desktop, cursor or generic")
	fs.StringVar(&f.endpoint, "endpoint", "", "MCP endpoint, for example https://fleetops.example.test/mcp")
	fs.StringVar(&f.issuer, "issuer", "", "credential issuer; defaults to the endpoint origin")
	fs.StringVar(&f.auth, "auth", string(mcpclient.AuthStaticToken), "credential kind: static_token or oauth_client")
	fs.StringVar(&f.credentialRef, "credential-ref", "", "public client id or label; never the secret")
	fs.StringVar(&f.contractVersion, "contract-version", "", "MCP contract revision the entry targets, for example 2026-07-28")
	fs.StringVar(&f.configPath, "config-path", "", "override the client profile's default configuration path")
	fs.Var(&f.scopes, "scope", "repeatable permission the client requests, for example --scope mcp.read")
	fs.BoolVar(&f.force, "force", false, "replace an entry this tool did not write or one edited by hand")
	fs.BoolVar(&f.secretStdin, "secret-stdin", false, "read the credential from standard input instead of argv")
	fs.StringVar(&f.secretFile, "secret-file", "", "read the credential from a 0600 file")
	fs.StringVar(&f.statePath, "state", "", "override the local state file path")
	fs.StringVar(&f.secretDir, "secret-dir", "", "override the protected secret directory of the file backend")
	fs.StringVar(&f.secretBackend, "secret-backend", string(mcpclient.BackendFile), "keystore backend: file or env")
}

// runMCP implements the `mcp` group. `mcp config <verb>` and `mcp <verb>` are the same request;
// the documented spelling is `mcp config`, and the short one exists so a typo-free abbreviation
// works.
func (a *App) runMCP(ctx context.Context, global, args []string) int {
	if len(args) > 0 && args[0] == "config" {
		args = args[1:]
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		flags, positional, err := a.parseFlags("mcp config", global, args, nil)
		if err != nil {
			return a.usageFailure(flags, err)
		}
		if done, code := a.preflight(flags); done {
			return code
		}
		if len(positional) > 0 {
			return a.unknownCommand(global, "mcp config "+positional[0])
		}
		return a.usageFailure(flags, fmt.Errorf(
			"mcp config requires a subcommand: generate, install, list, status, show, update, rollback, rotate or remove"))
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "generate", "preview":
		return a.runMCPGenerate(global, rest)
	case "install":
		return a.runMCPInstall(ctx, global, rest)
	case "list", "ls":
		return a.runMCPList(global, rest)
	case "show":
		return a.runMCPShow(global, rest)
	case "update":
		return a.runMCPUpdate(ctx, global, rest)
	case "remove", "rm":
		return a.runMCPRemove(ctx, global, rest)
	case "rollback":
		return a.runMCPRollback(ctx, global, rest)
	case "rotate":
		return a.runMCPRotate(ctx, global, rest)
	case "status":
		return a.runMCPStatus(global, rest)
	default:
		return a.unknownCommand(global, "mcp config "+verb)
	}
}

// mcpTarget builds the generator target from the flags.
func (f *mcpConfigFlags) target() (mcpclient.Target, error) {
	profile := mcpclient.ProfileID(strings.TrimSpace(f.profile))
	if profile == "" {
		return mcpclient.Target{}, errors.New("--profile is required")
	}
	if strings.TrimSpace(f.alias) == "" {
		return mcpclient.Target{}, errors.New("--alias is required")
	}
	if strings.TrimSpace(f.endpoint) == "" {
		return mcpclient.Target{}, errors.New("--endpoint is required")
	}
	if strings.TrimSpace(f.contractVersion) == "" {
		return mcpclient.Target{}, errors.New("--contract-version is required")
	}
	return mcpclient.Target{
		Alias:           strings.TrimSpace(f.alias),
		Profile:         profile,
		ConfigPath:      strings.TrimSpace(f.configPath),
		Endpoint:        strings.TrimSpace(f.endpoint),
		Issuer:          strings.TrimSpace(f.issuer),
		Auth:            mcpclient.AuthKind(strings.TrimSpace(f.auth)),
		CredentialRef:   strings.TrimSpace(f.credentialRef),
		Scopes:          f.scopes,
		ContractVersion: strings.TrimSpace(f.contractVersion),
	}, nil
}

// runMCPGenerate prints a template without writing anything.
func (a *App) runMCPGenerate(global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config generate", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(globalFlags, errUnexpectedArguments("mcp config generate", positional))
	}
	target, err := flags.target()
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	artifact, err := mcpclient.Generate(target)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	return a.writeDocument(session, artifact, func() {
		fmt.Fprint(a.env.Stdout, artifact.Snippet)
		for _, warning := range artifact.Warnings {
			fmt.Fprintf(a.env.Stderr, "%s\n", warning)
		}
	})
}

// runMCPInstall writes one entry, taking a backup and preserving every foreign server.
func (a *App) runMCPInstall(ctx context.Context, global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config install", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(globalFlags, errUnexpectedArguments("mcp config install", positional))
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	target, err := flags.target()
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	secret, err := a.readSecret(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	result, err := manager.Install(ctx, mcpclient.InstallRequest{
		Alias:           target.Alias,
		Profile:         target.Profile,
		ConfigPath:      target.ConfigPath,
		Endpoint:        target.Endpoint,
		Issuer:          target.Issuer,
		Auth:            target.Auth,
		CredentialRef:   target.CredentialRef,
		Scopes:          target.Scopes,
		ContractVersion: target.ContractVersion,
		Secret:          secret,
		Force:           flags.force,
	})
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, result, func() {
		fmt.Fprintf(a.env.Stdout, "%s\n", session.catalog.Tf(messages.MsgMCPInstalled, map[string]string{
			"alias": result.Instance.Alias,
			"path":  result.Path,
		}))
		if result.BackupPath != "" {
			fmt.Fprintf(a.env.Stdout, "%s\n", session.catalog.Tf(messages.MsgMCPBackup, map[string]string{
				"path": result.BackupPath,
			}))
		}
	})
}

// runMCPList prints the recorded installations.
func (a *App) runMCPList(global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config list", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(globalFlags, errUnexpectedArguments("mcp config list", positional))
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	instances, err := manager.List()
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, instances, func() {
		renderMCPInstances(a.env.Stdout, session, instances)
	})
}

// runMCPShow prints one recorded installation's generated entry.
func (a *App) runMCPShow(global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config show", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(globalFlags, "mcp config show", "<alias>")
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	artifact, err := manager.Show(positional[0])
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, artifact, func() {
		fmt.Fprint(a.env.Stdout, artifact.Snippet)
		for _, warning := range artifact.Warnings {
			fmt.Fprintf(a.env.Stderr, "%s\n", warning)
		}
	})
}

// runMCPUpdate regenerates one installation against a new contract.
func (a *App) runMCPUpdate(ctx context.Context, global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config update", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(globalFlags, "mcp config update", "<alias>")
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	if strings.TrimSpace(flags.endpoint) == "" || strings.TrimSpace(flags.contractVersion) == "" {
		return a.usageFailure(globalFlags, errors.New("--endpoint and --contract-version are required"))
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	result, err := manager.Update(ctx, positional[0], mcpclient.Descriptor{
		Endpoint:        strings.TrimSpace(flags.endpoint),
		Issuer:          strings.TrimSpace(flags.issuer),
		ContractVersion: strings.TrimSpace(flags.contractVersion),
		Scopes:          flags.scopes,
	}, flags.force)
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, result, func() {
		fmt.Fprintf(a.env.Stdout, "%s\n", session.catalog.Tf(messages.MsgMCPUpdated, map[string]string{
			"alias":   result.Instance.Alias,
			"path":    result.Path,
			"version": result.Instance.ContractVersion,
		}))
	})
}

// runMCPRemove deletes the FleetOps entry and its stored secret.
func (a *App) runMCPRemove(ctx context.Context, global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config remove", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(globalFlags, "mcp config remove", "<alias>")
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	result, err := manager.Remove(ctx, positional[0])
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, result, func() {
		fmt.Fprintf(a.env.Stdout, "%s\n", session.catalog.Tf(messages.MsgMCPRemoved, map[string]string{
			"alias": result.Instance.Alias,
			"path":  result.Path,
		}))
	})
}

// runMCPRollback restores the newest backup.
func (a *App) runMCPRollback(ctx context.Context, global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config rollback", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(globalFlags, "mcp config rollback", "<alias>")
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	result, err := manager.Rollback(ctx, positional[0])
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, result, func() {
		fmt.Fprintf(a.env.Stdout, "%s\n", session.catalog.Tf(messages.MsgMCPRolledBack, map[string]string{
			"alias":  result.Instance.Alias,
			"path":   result.Path,
			"backup": result.BackupPath,
		}))
	})
}

// runMCPRotate replaces the stored credential without touching the configuration.
func (a *App) runMCPRotate(ctx context.Context, global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config rotate", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(globalFlags, "mcp config rotate", "<alias>")
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	secret, err := a.readSecret(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	if secret == "" {
		return a.usageFailure(globalFlags, errors.New("--secret-stdin or --secret-file is required"))
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	if err := manager.RotateSecret(ctx, positional[0], secret); err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, map[string]string{"alias": positional[0], "status": "rotated"}, func() {
		fmt.Fprintf(a.env.Stdout, "%s\n", session.catalog.Tf(messages.MsgMCPSecretStored, map[string]string{
			"alias": positional[0],
		}))
	})
}

// runMCPStatus compares every installation with the current contract.
func (a *App) runMCPStatus(global, args []string) int {
	var flags mcpConfigFlags
	globalFlags, positional, err := a.parseFlags("mcp config status", global, args, flags.register)
	if err != nil {
		return a.usageFailure(globalFlags, err)
	}
	if done, code := a.preflight(globalFlags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(globalFlags, errUnexpectedArguments("mcp config status", positional))
	}
	session, sessionErr := a.resolveSession(globalFlags)
	if sessionErr != nil {
		return a.failWithFlags(globalFlags, sessionErr)
	}
	if strings.TrimSpace(flags.endpoint) == "" || strings.TrimSpace(flags.contractVersion) == "" {
		return a.usageFailure(globalFlags, errors.New("--endpoint and --contract-version are required"))
	}
	manager, err := a.mcpManager(&flags)
	if err != nil {
		return a.fail(session, err)
	}
	statuses, err := manager.Statuses(mcpclient.Descriptor{
		Endpoint:        strings.TrimSpace(flags.endpoint),
		Issuer:          strings.TrimSpace(flags.issuer),
		ContractVersion: strings.TrimSpace(flags.contractVersion),
		Scopes:          flags.scopes,
	})
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, statuses, func() {
		renderMCPStatuses(a.env.Stdout, session, statuses)
	})
}

// mcpManager builds the local manager from the flags and the environment.
func (a *App) mcpManager(flags *mcpConfigFlags) (*mcpclient.Manager, error) {
	goos := a.env.GOOS
	if goos == "" {
		goos = "linux"
	}
	home := a.env.HomeDir
	if home == "" {
		resolved, err := os.UserHomeDir()
		if err != nil {
			return nil, &output.ConfigError{Message: "the home directory could not be resolved", Cause: err}
		}
		home = resolved
	}
	statePath := strings.TrimSpace(flags.statePath)
	if statePath == "" {
		statePath = mcpclient.DefaultStatePath(goos, home)
	}
	secretDirectory := strings.TrimSpace(flags.secretDir)
	if secretDirectory == "" {
		secretDirectory = mcpclient.DefaultSecretDirectory(goos, home)
	}
	store, err := mcpclient.ResolveKeyStore(mcpclient.KeyStoreConfig{
		Backend:   mcpclient.SecretBackend(strings.TrimSpace(flags.secretBackend)),
		Directory: secretDirectory,
	})
	if err != nil {
		return nil, &output.ConfigError{Message: err.Error(), Cause: err}
	}
	manager, err := mcpclient.NewManager(mcpclient.Config{
		StatePath: statePath,
		KeyStore:  store,
		GOOS:      goos,
		HomeDir:   home,
		Now:       func() time.Time { return a.env.Now().UTC() },
	})
	if err != nil {
		return nil, &output.ConfigError{Message: err.Error(), Cause: err}
	}
	return manager, nil
}

// readSecret reads the one-time credential from stdin or a protected file. It is never accepted
// on the command line: argv is visible to other local processes.
func (a *App) readSecret(flags *mcpConfigFlags) (string, error) {
	if flags.secretStdin && flags.secretFile != "" {
		return "", &output.UsageError{Message: "--secret-stdin and --secret-file are mutually exclusive"}
	}
	switch {
	case flags.secretStdin:
		reader := a.env.CredentialStream
		if reader == nil {
			reader = os.Stdin
		}
		raw, err := io.ReadAll(io.LimitReader(reader, 4096))
		if err != nil {
			return "", &output.ConfigError{Message: "the credential could not be read from standard input", Cause: err}
		}
		return strings.TrimSpace(string(raw)), nil
	case flags.secretFile != "":
		path := strings.TrimSpace(flags.secretFile)
		info, err := os.Lstat(path)
		if err != nil {
			return "", &output.ConfigError{Message: "the credential file could not be read", Cause: err}
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return "", &output.ConfigError{
				Message: "the credential file must be a regular file that only its owner can read",
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", &output.ConfigError{Message: "the credential file could not be read", Cause: err}
		}
		return strings.TrimSpace(string(raw)), nil
	default:
		return "", nil
	}
}

// renderMCPInstances prints a compact table of the recorded installations.
func renderMCPInstances(writer io.Writer, session *session, instances []mcpclient.Instance) {
	if len(instances) == 0 {
		fmt.Fprintf(writer, "%s\n", session.catalog.T(messages.MsgMCPEmpty))
		return
	}
	fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n",
		session.catalog.T(messages.MsgMCPAlias),
		session.catalog.T(messages.MsgMCPProfile),
		session.catalog.T(messages.MsgMCPVersion),
		session.catalog.T(messages.MsgMCPPath))
	for _, instance := range instances {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n",
			instance.Alias, instance.Profile, instance.ContractVersion, instance.Path)
	}
}

// renderMCPStatuses prints the freshness of every installation.
func renderMCPStatuses(writer io.Writer, session *session, statuses []mcpclient.Status) {
	if len(statuses) == 0 {
		fmt.Fprintf(writer, "%s\n", session.catalog.T(messages.MsgMCPEmpty))
		return
	}
	fmt.Fprintf(writer, "%s\t%s\t%s\n",
		session.catalog.T(messages.MsgMCPAlias),
		session.catalog.T(messages.MsgMCPState),
		session.catalog.T(messages.MsgMCPVersion))
	for _, status := range statuses {
		fmt.Fprintf(writer, "%s\t%s\t%s\n", status.Alias, status.Freshness,
			status.InstalledVersion+" -> "+status.CurrentVersion)
	}
}
