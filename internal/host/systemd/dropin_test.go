package systemd_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/host/systemd"
)

// dropinRunner simulates the two fixed commands the drop-in store needs.
//
// It mirrors execrun.Runner: the binary name is part of the runner, not the argv, so Run prepends
// the configured binary before recording. A fake that did not prefix would hide the duplicated
// binary bug the production runner would reintroduce.
type dropinRunner struct {
	calls       [][]string
	binary      string
	daemonError error
	show        string
}

func (r *dropinRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	binary := r.binary
	if binary == "" {
		binary = "systemctl"
	}
	full := append([]string{binary}, argv...)
	r.calls = append(r.calls, append([]string(nil), full...))
	if len(argv) == 0 {
		return nil, errors.New("empty argv")
	}
	switch argv[0] {
	case "show":
		return []byte(r.show), nil
	case "daemon-reload":
		return nil, r.daemonError
	default:
		return nil, errors.New("unexpected fixed command")
	}
}

func newDropinFixture(t *testing.T, runner systemd.Runner, verify systemd.DropinVerifier) (*systemd.DropinStore, string) {
	t.Helper()
	root := t.TempDir()
	reader, err := systemd.New(systemd.Config{
		Runner:     runner,
		Patterns:   []string{"nginx.*", "systemd-*"},
		RuntimeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("build reader: %v", err)
	}
	store, err := systemd.NewDropinStore(systemd.DropinConfig{
		Reader:   reader,
		Root:     root,
		Verifier: verify,
	})
	if err != nil {
		t.Fatalf("build drop-in store: %v", err)
	}
	return store, root
}

func noVerify(context.Context, string, []byte) error { return nil }

func dropinSpec(content string) adapters.DropinSpec {
	digest := sha256Text(content)
	return adapters.DropinSpec{
		Name:     "10-fleetops.conf",
		Content:  []byte(content),
		Revision: digest,
	}
}

func sha256Text(content string) string {
	// Keep the expected digest independent of the production helper: this is the standard
	// SHA-256 rendering the domain validation requires.
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// TestDropinApplyWritesAtomicallyAndKeepsABackup proves the happy path and the explicit rollback
// point: the second apply preserves the first body as `.bak` and returns both hashes.
func TestDropinApplyWritesAtomicallyAndKeepsABackup(t *testing.T) {
	t.Parallel()
	runner := &dropinRunner{show: "Id=nginx.service\nActiveState=active\nLoadState=loaded\n\n"}
	store, root := newDropinFixture(t, runner, systemd.VerifyFunc(noVerify))
	ctx := context.Background()
	unit := adapters.UnitRef{Name: "nginx.service"}

	first := dropinSpec("[Service]\nRestart=always\n")
	result, err := store.ApplyDropin(ctx, unit, first)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if result.BeforeSHA256 != "absent" || result.AfterSHA256 != first.Revision || result.Backup {
		t.Fatalf("first result = %+v", result)
	}
	path := filepath.Join(root, "nginx.service.d", "10-fleetops.conf")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read applied file: %v", err)
	}
	if string(body) != string(first.Content) {
		t.Fatalf("applied body = %q", body)
	}

	second := dropinSpec("[Service]\nRestart=on-failure\n")
	second.Before = first.Revision
	result, err = store.ApplyDropin(ctx, unit, second)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if result.BeforeSHA256 != first.Revision || !result.Backup {
		t.Fatalf("second result = %+v", result)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(backup) != string(first.Content) {
		t.Fatalf("backup body = %q, want the first body", backup)
	}
}

// TestDropinVerificationFailureLeavesNoFile is the "verify 失败不落盘" proof: the staged bytes are
// rejected before the live path exists, and no backup or temp file is left behind.
func TestDropinVerificationFailureLeavesNoFile(t *testing.T) {
	t.Parallel()
	runner := &dropinRunner{show: "Id=nginx.service\nActiveState=active\n\n"}
	store, root := newDropinFixture(t, runner, systemd.VerifyFunc(func(context.Context, string, []byte) error {
		return errors.New("syntax error")
	}))
	_, err := store.ApplyDropin(context.Background(), adapters.UnitRef{Name: "nginx.service"},
		dropinSpec("[Service]\nBroken=\n"))
	if !errors.Is(err, adapters.ErrDropinVerification) {
		t.Fatalf("err = %v, want ErrDropinVerification", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "nginx.service.d", "10-fleetops.conf")); !os.IsNotExist(statErr) {
		t.Fatalf("the live file exists after a failed verification: %v", statErr)
	}
	entries, readErr := os.ReadDir(filepath.Join(root, "nginx.service.d"))
	if readErr == nil && len(entries) != 0 {
		t.Fatalf("temporary files were left behind: %v", entries)
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatalf("read directory: %v", readErr)
	}
}

// TestDropinDaemonReloadFailureRestoresThePreviousVersion proves a failure after the first write
// rolls back to the exact previous body.
func TestDropinDaemonReloadFailureRestoresThePreviousVersion(t *testing.T) {
	t.Parallel()
	runner := &dropinRunner{show: "Id=nginx.service\nActiveState=active\n\n"}
	store, root := newDropinFixture(t, runner, systemd.VerifyFunc(noVerify))
	ctx := context.Background()
	unit := adapters.UnitRef{Name: "nginx.service"}
	first := dropinSpec("[Service]\nRestart=always\n")
	if _, err := store.ApplyDropin(ctx, unit, first); err != nil {
		t.Fatalf("first apply: %v", err)
	}

	runner.daemonError = errors.New("manager refused")
	second := dropinSpec("[Service]\nRestart=no\n")
	second.Before = first.Revision
	_, err := store.ApplyDropin(ctx, unit, second)
	if !errors.Is(err, adapters.ErrDropinRolledBack) {
		t.Fatalf("err = %v, want ErrDropinRolledBack", err)
	}
	body, readErr := os.ReadFile(filepath.Join(root, "nginx.service.d", "10-fleetops.conf"))
	if readErr != nil {
		t.Fatalf("read restored file: %v", readErr)
	}
	if string(body) != string(first.Content) {
		t.Fatalf("restored body = %q, want the first body", body)
	}
	if _, statErr := os.Stat(filepath.Join(root, "nginx.service.d", "10-fleetops.conf.bak")); !os.IsNotExist(statErr) {
		t.Fatalf("the backup was not consumed by the restore: %v", statErr)
	}
}

// TestDropinRefusesPathAndScopeEscapes covers traversal names, unregistered units, protected
// units and a symlinked destination. None of them may reach a write.
func TestDropinRefusesPathAndScopeEscapes(t *testing.T) {
	t.Parallel()
	runner := &dropinRunner{show: "Id=nginx.service\nActiveState=active\n\n"}
	store, root := newDropinFixture(t, runner, systemd.VerifyFunc(noVerify))

	badNames := []string{"../evil.conf", "sub/evil.conf", "/etc/evil.conf", "-evil.conf", "evil.txt", "..conf"}
	for _, name := range badNames {
		spec := dropinSpec("[Service]\nRestart=always\n")
		spec.Name = name
		if _, err := store.ApplyDropin(context.Background(), adapters.UnitRef{Name: "nginx.service"}, spec); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	if _, err := store.ApplyDropin(context.Background(), adapters.UnitRef{Name: "ssh.service"},
		dropinSpec("[Service]\nRestart=always\n")); err == nil {
		t.Error("an unregistered unit was accepted")
	}
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nginx.service.d"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "nginx.service.d", "10-fleetops.conf")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := store.ApplyDropin(context.Background(), adapters.UnitRef{Name: "nginx.service"},
		dropinSpec("[Service]\nRestart=always\n")); err == nil {
		t.Fatal("a symlinked destination was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "10-fleetops.conf")); !os.IsNotExist(err) {
		t.Fatalf("a write escaped the root: %v", err)
	}
}

// TestDropinRefusesProtectedUnits keeps the built-in floor in front of the new write path.
func TestDropinRefusesProtectedUnits(t *testing.T) {
	t.Parallel()
	runner := &dropinRunner{show: "Id=systemd-logind.service\nActiveState=active\n\n"}
	store, _ := newDropinFixture(t, runner, systemd.VerifyFunc(noVerify))
	_, err := store.ApplyDropin(context.Background(), adapters.UnitRef{Name: "systemd-logind.service"},
		dropinSpec("[Service]\nRestart=always\n"))
	if err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("err = %v, want a protected-unit refusal", err)
	}
}

// TestDropinReadBackReturnsTheExactBody proves the read path is bounded and exact.
func TestDropinReadBackReturnsTheExactBody(t *testing.T) {
	t.Parallel()
	runner := &dropinRunner{show: "Id=nginx.service\nActiveState=active\n\n"}
	store, _ := newDropinFixture(t, runner, systemd.VerifyFunc(noVerify))
	spec := dropinSpec("[Service]\nRestart=always\n")
	if _, err := store.ApplyDropin(context.Background(), adapters.UnitRef{Name: "nginx.service"}, spec); err != nil {
		t.Fatalf("apply: %v", err)
	}
	state, err := store.ReadDropin(context.Background(), adapters.UnitRef{Name: "nginx.service"}, spec.Name)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(state.Content) != string(spec.Content) || state.ContentSHA256 != spec.Revision {
		t.Fatalf("state = %+v", state)
	}
}

// TestAnalyzeVerifierUsesAFixedArgv proves the production verifier asks systemd-analyze to parse a
// staged unit and never builds a shell string.
//
// The fake runner mirrors execrun.Runner, which prepends its configured binary to the argv the
// adapter passes. The assertion is therefore on the final argv: exactly one binary name, then the
// subcommand. A second binary name would be the duplicated-command bug.
func TestAnalyzeVerifierUsesAFixedArgv(t *testing.T) {
	t.Parallel()
	runner := &analyzeRunner{binary: "systemd-analyze"}
	verifier := &systemd.AnalyzeVerifier{Runner: runner}
	if err := verifier.Verify(context.Background(), "nginx.service", []byte("[Service]\nRestart=always\n")); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("calls = %v", runner.calls)
	}
	got := runner.calls[0]
	want := []string{"systemd-analyze", "verify", "--man=no", "--"}
	if len(got) != 5 || !reflect.DeepEqual(got[:4], want) {
		t.Fatalf("argv = %v, want %v followed by the staged path", got, want)
	}
	if got[0] == "verify" || got[1] == "systemd-analyze" {
		t.Fatalf("argv = %v repeats the binary name", got)
	}
	if filepath.Ext(got[4]) != ".service" {
		t.Fatalf("staged path = %q", got[4])
	}
}

type analyzeRunner struct {
	calls  [][]string
	binary string
}

func (r *analyzeRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	binary := r.binary
	if binary == "" {
		binary = "systemd-analyze"
	}
	r.calls = append(r.calls, append([]string{binary}, argv...))
	return nil, nil
}
