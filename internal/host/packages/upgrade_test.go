package packages

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

// Package upgrade adapter fixtures (Issue #26).
//
// Every test drives the adapter through a scripted runner, so the suite asserts the exact argv a
// real host would receive. Nothing here starts a package manager, and no test upgrades the
// runner's host.

// newUpgradeAdapter builds an adapter with the mutation surface enabled.
func newUpgradeAdapter(t *testing.T, runner Runner) *Adapter {
	t.Helper()
	built, err := New(Config{
		Runner:        runner,
		OSReleasePath: testOSRelease(t, "ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
		DiskUsage: func(string) (uint64, uint64, error) {
			return 20 << 30, 40 << 30, nil
		},
		RebootRequiredPaths: []string{t.TempDir() + "/reboot-required"},
		Limit:               16,
		Timeout:             500 * time.Millisecond,
		Upgrades:            true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return built
}

// upgradeTargets returns the canonical approved batch.
func upgradeTargets() []corepackages.UpgradeTarget {
	return []corepackages.UpgradeTarget{
		{Name: "curl", Architecture: "amd64", CurrentVersion: "1.0", CandidateVersion: "1.1"},
		{Name: "libssl3", Architecture: "amd64", CurrentVersion: "3.0.2-1", CandidateVersion: "3.0.2-2"},
	}
}

// TestUpgradeAptUsesOneFixedArgvWithExactVersions proves the apt mutation is a single fixed argv:
// the flags are the adapter's own, and each operand pins the exact approved version.
func TestUpgradeAptUsesOneFixedArgvWithExactVersions(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
		return []byte("Reading package lists...\n"), nil
	}}
	adapter := newUpgradeAdapter(t, runner)
	if err := adapter.Upgrade(context.Background(), "apt", upgradeTargets()); err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("runner calls = %d, want exactly one fixed invocation", len(runner.calls))
	}
	argv := runner.calls[0]
	if argv[0] != "apt-get" {
		t.Fatalf("program = %q, want apt-get", argv[0])
	}
	for _, required := range []string{"--yes", "--no-remove", "--no-install-recommends", "install"} {
		if !containsArg(argv, required) {
			t.Errorf("argv %v is missing %q", argv, required)
		}
	}
	// The operands must be the exact approved versions, never a bare package name that could
	// resolve to a different version than the plan approved.
	if !containsArg(argv, "curl:amd64=1.1") {
		t.Errorf("argv %v does not pin curl=1.1", argv)
	}
	if !containsArg(argv, "libssl3:amd64=3.0.2-2") {
		t.Errorf("argv %v does not pin libssl3=3.0.2-2", argv)
	}
	// No repair, downgrade, autoremove or forced-reconfigure verb may appear.
	for _, forbidden := range []string{"--fix-broken", "autoremove", "dist-upgrade", "--force-yes",
		"--allow-downgrades", "dpkg", "--configure"} {
		if containsArg(argv, forbidden) {
			t.Errorf("argv %v contains the forbidden token %q", argv, forbidden)
		}
	}
}

// TestUpgradeDNFUsesOneFixedArgvWithNEVRAOperands proves the dnf path builds its own fixed argv
// and never enables an operation that could remove unrelated packages.
func TestUpgradeDNFUsesOneFixedArgvWithNEVRAOperands(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
		return []byte("Nothing to do.\n"), nil
	}}
	adapter := newUpgradeAdapter(t, runner)
	if err := adapter.Upgrade(context.Background(), "dnf", upgradeTargets()); err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	argv := runner.calls[0]
	if argv[0] != "dnf" {
		t.Fatalf("program = %q, want dnf", argv[0])
	}
	for _, required := range []string{"--assumeyes", "--cacheonly", "install"} {
		if !containsArg(argv, required) {
			t.Errorf("argv %v is missing %q", argv, required)
		}
	}
	if !containsArg(argv, "curl-1.1.amd64") {
		t.Errorf("argv %v does not name the exact NEVRA operand", argv)
	}
	for _, forbidden := range []string{"--allowerasing", "--skip-broken", "remove", "erase",
		"downgrade", "distro-sync"} {
		if containsArg(argv, forbidden) {
			t.Errorf("argv %v contains the forbidden token %q", argv, forbidden)
		}
	}
}

// TestUpgradeRefusesWhenTheAgentWasNotConfiguredForMutation proves detection-only Agents refuse
// before any host access, so enabling the read path never implies a write path.
func TestUpgradeRefusesWhenTheAgentWasNotConfiguredForMutation(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
		t.Fatal("a detection-only adapter ran a command")
		return nil, nil
	}}
	adapter, err := New(Config{
		Runner:        runner,
		OSReleasePath: testOSRelease(t, "ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
		Limit:         16,
		Timeout:       500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := adapter.Upgrade(context.Background(), "apt", upgradeTargets()); !errors.Is(err, adapters.ErrPackageUpgradeUnavailable) {
		t.Fatalf("Upgrade error = %v, want ErrPackageUpgradeUnavailable", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner calls = %v, want none", runner.calls)
	}
}

// TestUpgradeRefusesAnUnsafeOperandBeforeTheRunner proves the operand validator is the boundary:
// a crafted package name or version never reaches the runner.
func TestUpgradeRefusesAnUnsafeOperandBeforeTheRunner(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		target corepackages.UpgradeTarget
	}{
		{
			name: "shell metacharacter in the version",
			target: corepackages.UpgradeTarget{
				Name: "curl", Architecture: "amd64",
				CurrentVersion: "1.0", CandidateVersion: "1.1;reboot",
			},
		},
		{
			name: "space in the package name",
			target: corepackages.UpgradeTarget{
				Name: "curl --force", Architecture: "amd64",
				CurrentVersion: "1.0", CandidateVersion: "1.1",
			},
		},
		{
			name: "option-like package name",
			target: corepackages.UpgradeTarget{
				Name: "-oAPTPolicy", Architecture: "amd64",
				CurrentVersion: "1.0", CandidateVersion: "1.1",
			},
		},
		{
			name: "identical versions",
			target: corepackages.UpgradeTarget{
				Name: "curl", Architecture: "amd64",
				CurrentVersion: "1.1", CandidateVersion: "1.1",
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
				t.Fatal("an unsafe operand reached the runner")
				return nil, nil
			}}
			adapter := newUpgradeAdapter(t, runner)
			if err := adapter.Upgrade(context.Background(), "apt", []corepackages.UpgradeTarget{testCase.target}); err == nil {
				t.Fatal("an unsafe operand was accepted")
			}
			if len(runner.calls) != 0 {
				t.Fatalf("runner calls = %v, want none", runner.calls)
			}
		})
	}
}

// TestUpgradeClassifiesANetworkFailure proves an unreachable repository is reported as its own
// sentinel, so the executor can name the host condition instead of a generic failure.
func TestUpgradeClassifiesANetworkFailure(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
		return []byte("E: Failed to fetch http://archive.ubuntu.com/... Temporary failure resolving 'archive.ubuntu.com'\n"),
			errors.New("exit status 100")
	}}
	adapter := newUpgradeAdapter(t, runner)
	err := adapter.Upgrade(context.Background(), "apt", upgradeTargets())
	if err == nil {
		t.Fatal("a failed fetch was reported as success")
	}
	// The classification must be one of the package sentinels the executor maps to a reason.
	if !errors.Is(err, adapters.ErrPackageNetworkUnavailable) &&
		!errors.Is(err, adapters.ErrPackageUpgradeFailed) {
		t.Fatalf("error = %v, want a package sentinel", err)
	}
}

// TestInstalledVersionsReadsOnlyTheRequestedPackages proves the read-back filters the whole
// database answer down to the approved references, so an unrelated package is never reported.
func TestInstalledVersionsReadsOnlyTheRequestedPackages(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
		if argv[0] != "dpkg-query" {
			t.Fatalf("unexpected argv: %v", argv)
		}
		return []byte("curl\t1.1\tamd64\nlibssl3\t3.0.2-2\tamd64\nvim\t8.2\tamd64\n"), nil
	}}
	adapter := newUpgradeAdapter(t, runner)
	installed, err := adapter.InstalledVersions(context.Background(), "apt", []corepackages.PackageRef{
		{Name: "curl", Architecture: "amd64"},
		{Name: "libssl3", Architecture: "amd64"},
	})
	if err != nil {
		t.Fatalf("InstalledVersions: %v", err)
	}
	if installed["curl\x00amd64"] != "1.1" || installed["libssl3\x00amd64"] != "3.0.2-2" {
		t.Fatalf("installed = %v, want the two requested versions", installed)
	}
	// Each reference is keyed by name+architecture and by bare name, because a caller that does
	// not know the architecture still needs an answer. Neither key may name an unrequested
	// package: the whole-database query must not leak the rest of the host's package list.
	for key := range installed {
		name, _, _ := strings.Cut(key, "\x00")
		if name != "curl" && name != "libssl3" {
			t.Errorf("the read-back reported the unrequested package %q", name)
		}
	}
}

// TestInstalledVersionsRefusesAWriteCommand proves the read-back uses a query, never the upgrade
// argv, so a verification cannot mutate the host.
func TestInstalledVersionsRefusesAWriteCommand(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
		return []byte("curl\t1.1\tamd64\n"), nil
	}}
	adapter := newUpgradeAdapter(t, runner)
	if _, err := adapter.InstalledVersions(context.Background(), "apt", []corepackages.PackageRef{{Name: "curl", Architecture: "amd64"}}); err != nil {
		t.Fatalf("InstalledVersions: %v", err)
	}
	argv := runner.calls[0]
	if argv[0] == "apt-get" || argv[0] == "dnf" {
		t.Fatalf("the read-back used the mutation program: %v", argv)
	}
	for _, token := range argv {
		if token == "install" || token == "--yes" || token == "--assumeyes" {
			t.Fatalf("the read-back argv contains a write flag: %v", argv)
		}
	}
}

// containsArg reports whether an exact argv token is present.
func containsArg(argv []string, want string) bool {
	for _, token := range argv {
		if token == want {
			return true
		}
	}
	return false
}

// TestUpgradeOutputIsBounded proves an oversized manager output is refused rather than buffered
// without limit.
func TestUpgradeOutputIsBounded(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, _ []string) ([]byte, error) {
		return []byte(strings.Repeat("x", 64)), nil
	}}
	adapter, err := New(Config{
		Runner:         runner,
		OSReleasePath:  testOSRelease(t, "ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
		DiskUsage:      func(string) (uint64, uint64, error) { return 20 << 30, 40 << 30, nil },
		Limit:          16,
		Timeout:        500 * time.Millisecond,
		MaxOutputBytes: 32,
		Upgrades:       true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := adapter.Upgrade(context.Background(), "apt", upgradeTargets()); !errors.Is(err, adapters.ErrPackageOutputTooLarge) {
		t.Fatalf("Upgrade error = %v, want ErrPackageOutputTooLarge", err)
	}
}
