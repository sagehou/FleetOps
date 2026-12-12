// Command fleetopsctl is the local operator CLI.
//
// The authentication commands here exist for recovery when the Web UI is unreachable: an owner
// credential can be reset with a hidden interactive prompt. The credential is never accepted as a
// flag, never read from the environment and never printed. Authorization is possession of the
// local database file and the OS account that can read it.
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/buildinfo"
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
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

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
	default:
		return fmt.Errorf("unknown command %q", rest[0])
	}
}

func usage() error {
	return errors.New("usage: fleetopsctl auth reset-password --user <username>\n" +
		"       fleetopsctl setup-token [--yes]")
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
		RestoreWorkspace: filepath.Join(dataDir, "restore"),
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
