// Command fleetopsctl is the FleetOps command-line client and local recovery tool.
//
// The normal command tree is a thin shell: it resolves the on-disk paths and the process
// environment and hands both to internal/cli/command, so every REST command stays testable
// without a real process. Two local commands are different: first-run setup-token rotation and
// an owner credential reset must work when the API or its configuration is unavailable, so they
// are dispatched before any API configuration is resolved. They open the local database directly,
// never accept a credential as a flag, and never print one.
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/cli/command"
	"github.com/sagehou/FleetOps/internal/cli/config"
	"github.com/sagehou/FleetOps/internal/cli/creds"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"golang.org/x/term"
)

const (
	commandName    = "fleetopsctl"
	defaultDataDir = "/var/lib/fleetops"
)

func main() {
	// The version is the released identifier only; the commit belongs in `--version`, which
	// prints the full build document shared with the other FleetOps binaries.
	command.Version = buildinfo.Current().Version

	// Ctrl-C or SIGTERM cancels an in-flight request so the exit path stays immediate.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	// Recovery commands do not depend on the API configuration; dispatching them first keeps a
	// broken settings file from locking an owner out of local recovery.
	if isLocalCommand(os.Args[1:]) {
		if hasHelpFlag(os.Args[1:]) {
			fmt.Fprintln(os.Stdout, localUsage)
			stop()
			os.Exit(0)
		}
		if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			stop()
			os.Exit(1)
		}
		stop()
		os.Exit(0)
	}

	env, err := buildEnvironment()
	if err != nil {
		// No command can run without its paths, and a credential must never be printed, so a
		// structured error on stderr plus the configuration exit code is the honest answer.
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("fleetopsctl could not resolve its configuration paths", slog.Any("error", err))
		stop()
		os.Exit(3)
	}

	code := command.Run(ctx, env, os.Args[1:])
	// The stop function is called before exiting rather than deferred: `os.Exit` skips
	// deferred calls, so a defer here would never run.
	stop()
	os.Exit(code)
}

// buildEnvironment resolves the process-level paths once.
func buildEnvironment() (command.Environment, error) {
	configPath, err := config.Path()
	if err != nil {
		return command.Environment{}, fmt.Errorf("resolve config path: %w", err)
	}
	credentialsPath, err := config.CredentialsPath()
	if err != nil {
		return command.Environment{}, fmt.Errorf("resolve credential path: %w", err)
	}

	return command.Environment{
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Env:             os.Environ(),
		CredentialStore: creds.NewStore(credentialsPath),
		ConfigPath:      configPath,
	}, nil
}

// localValueFlags are flags whose following token is a value, never a command name.
var localValueFlags = map[string]struct{}{
	"--server": {}, "-server": {},
	"--output": {}, "-output": {},
	"--language": {}, "-language": {},
	"--timeout": {}, "-timeout": {},
	"--data-dir": {}, "-data-dir": {},
	"--lang": {}, "-lang": {},
	"--mode": {}, "-mode": {},
	"--backup": {}, "-backup": {},
	"--retain": {}, "-retain": {},
	"--reason": {}, "-reason": {},
	"--target": {}, "-target": {},
	"--batch": {}, "-batch": {},
	"--version-format": {}, "-version-format": {},
}

// isLocalCommand reports whether the first positional token is a local recovery command.
//
// It skips global flags and their values so `fleetopsctl --server auth health` is still a REST
// command even though one of its values is literally "auth".
func isLocalCommand(args []string) bool {
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			if index+1 < len(args) {
				return isLocalName(args[index+1])
			}
			return false
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") {
				if _, takesValue := localValueFlags[arg]; takesValue {
					index++
				}
			}
			continue
		}
		return isLocalName(arg)
	}
	return false
}

func isLocalName(name string) bool {
	return name == "auth" || name == "setup-token" || name == "maintenance" || name == "disaster-recovery" || name == "skills"
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "-help" {
			return true
		}
	}
	return false
}

const localUsage = "usage: fleetopsctl [--data-dir <dir>] auth reset-password --user <username>\n" +
	"       fleetopsctl [--data-dir <dir>] setup-token [--yes]\n" +
	"       fleetopsctl [--data-dir <dir>] maintenance status|checkpoint|integrity-check|vacuum|backup|verify-restore\n" +
	"       fleetopsctl [--data-dir <dir>] disaster-recovery status|list|backup|drill|prune|workflow\n" +
	"       fleetopsctl [--data-dir <dir>] skills list|get|install|update|uninstall|check-update|download|clients"

// run executes one local recovery command. It is separate from main so its argument handling
// and hidden prompt are directly testable.
func run(args []string, stdin *os.File, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet(commandName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print build information and exit")
	versionFormat := fs.String("version-format", i18n.FormatJSON, "version report format: json or human")
	lang := fs.String("lang", "auto", "language for human-readable output: auto, en-US or zh-CN")
	dataDir := fs.String("data-dir", defaultDataDir, "data directory that contains fleetops.db")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if err := i18n.ValidateVersionFormat(*versionFormat); err != nil {
		return err
	}
	locale, err := i18n.ResolveLocale(*lang, os.Getenv, nil)
	if err != nil {
		return err
	}
	if *showVersion {
		if *versionFormat == i18n.FormatHuman {
			return i18n.WriteHumanVersion(stdout, locale)
		}
		return i18n.WriteJSON(stdout, buildinfo.Current())
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return usage()
	}
	renderer := i18n.NewHumanRenderer(locale)
	switch rest[0] {
	case "auth":
		return runAuth(rest[1:], *dataDir, stdin, stderr, renderer)
	case "setup-token":
		return runSetupToken(rest[1:], *dataDir, stdin, stdout, stderr, renderer)
	case "maintenance":
		return runMaintenance(rest[1:], *dataDir, stdout, stderr)
	case "disaster-recovery":
		return runDisasterRecovery(rest[1:], *dataDir, stdout, stderr)
	case "skills":
		return runSkills(rest[1:], *dataDir, stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q", rest[0])
	}
}

func usage() error {
	return errors.New(localUsage)
}

func runAuth(args []string, dataDir string, stdin *os.File, stderr io.Writer, renderer *i18n.HumanRenderer) error {
	if len(args) == 0 || args[0] != "reset-password" {
		return usage()
	}
	fs := flag.NewFlagSet("auth reset-password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	username := fs.String("user", "", "account username (required)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(*username) == "" {
		return errors.New("--user is required")
	}
	if !term.IsTerminal(int(stdin.Fd())) {
		return errors.New(renderer.Text(i18n.MsgCLIAuthResetTTY, nil))
	}
	fmt.Fprintln(stderr, renderer.Text(i18n.MsgCLIAuthResetHeader, nil))
	fmt.Fprintf(stderr, "%s: %s\n", renderer.Text(i18n.MsgCLIAuthResetUser, nil), *username)
	fmt.Fprint(stderr, renderer.Text(i18n.MsgCLIAuthResetPrompt, nil))
	first, err := term.ReadPassword(int(stdin.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return fmt.Errorf("read credential: %w", err)
	}
	defer zero(first)
	fmt.Fprint(stderr, renderer.Text(i18n.MsgCLIAuthResetConfirm, nil))
	second, err := term.ReadPassword(int(stdin.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return fmt.Errorf("read credential confirmation: %w", err)
	}
	defer zero(second)
	if len(first) != len(second) || subtle.ConstantTimeCompare(first, second) != 1 {
		return errors.New(renderer.Text(i18n.MsgCLIAuthResetMismatch, nil))
	}
	if err := domain.ValidatePassword(string(first), *username); err != nil {
		return err
	}

	ctx := context.Background()
	store, service, err := openService(ctx, dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	user, revoked, err := service.ResetPasswordLocal(ctx, *username, string(first))
	if err != nil {
		return errors.New(renderer.Text(i18n.MsgCLIAuthResetFailed, map[string]string{"detail": err.Error()}))
	}
	fmt.Fprintln(stderr, renderer.Text(i18n.MsgCLIAuthResetDone, map[string]string{
		"username": user.Username,
		"count":    fmt.Sprintf("%d", revoked),
	}))
	return nil
}

func runSetupToken(args []string, dataDir string, stdin *os.File, stdout, stderr io.Writer, renderer *i18n.HumanRenderer) error {
	fs := flag.NewFlagSet("setup-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	confirm := fs.Bool("yes", false, "confirm rotating the local setup token without a prompt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if !*confirm {
		fmt.Fprint(stderr, "Type 'yes' to issue a new setup token: ")
		reader := bufio.NewReader(stdin)
		answer, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read confirmation: %w", err)
		}
		if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
			return errors.New("aborted")
		}
	}
	ctx := context.Background()
	store, service, err := openService(ctx, dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	path, err := bootstrap.EnsureSetupToken(ctx, service, dataDir, true)
	if err != nil {
		if errors.Is(err, bootstrap.ErrSetupComplete) {
			return errors.New("setup is already complete; a setup token cannot be regenerated")
		}
		return err
	}
	fmt.Fprintln(stdout, renderer.Text(i18n.MsgCLIAuthSetupToken, map[string]string{"path": path}))
	return nil
}

func openService(ctx context.Context, dataDir string) (*sqlitestore.Store, *authsvc.Service, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, nil, errors.New("data directory is required")
	}
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dataDir, "fleetops.db"),
		BackupDirectory:  filepath.Join(dataDir, "backups"),
		RestoreWorkspace: filepath.Join(dataDir, "restore", "store"),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("open control plane database: %w", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		_ = store.Close()
		return nil, nil, fmt.Errorf("migrate control plane database: %w", err)
	}
	service, err := authsvc.New(store, authsvc.Config{SessionPolicy: domain.DefaultSessionPolicy()})
	if err != nil {
		_ = store.Close()
		return nil, nil, fmt.Errorf("initialise authentication: %w", err)
	}
	return store, service, nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
