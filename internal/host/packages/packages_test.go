package packages

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// scriptedRunner records the fixed argv it receives and answers from a script.
type scriptedRunner struct {
	calls  [][]string
	handle func(ctx context.Context, argv []string) ([]byte, error)
}

func (r *scriptedRunner) Run(ctx context.Context, argv []string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), argv...))
	return r.handle(ctx, argv)
}

// testOSRelease writes an os-release fixture and returns its path.
func testOSRelease(t *testing.T, content string) string {
	t.Helper()
	path := t.TempDir() + "/os-release"
	if err := writeFile(path, content); err != nil {
		t.Fatalf("write os-release: %v", err)
	}
	return path
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

// newTestAdapter builds an adapter with deterministic disk evidence and no reboot marker.
func newTestAdapter(t *testing.T, runner Runner, osRelease string) *Adapter {
	t.Helper()
	built, err := New(Config{
		Runner:        runner,
		OSReleasePath: osRelease,
		DiskUsage: func(string) (uint64, uint64, error) {
			return 123 << 20, 456 << 20, nil
		},
		RebootRequiredPaths: []string{t.TempDir() + "/reboot-required"},
		Limit:               16,
		Timeout:             500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return built
}

func aptRunner(t *testing.T) *scriptedRunner {
	t.Helper()
	return &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
		switch {
		case len(argv) == 2 && argv[1] == "--version":
			return []byte("apt 2.8.3 (amd64)\n"), nil
		case len(argv) == 4 && argv[1] == "--simulate" && argv[2] == "--quiet" && argv[3] == "upgrade":
			return []byte(`Inst libssl3 [3.0.2-1] (3.0.2-2 Ubuntu:24.04/noble-security [amd64])
`), nil
		default:
			t.Fatalf("unexpected argv: %v", argv)
			return nil, nil
		}
	}}
}

func TestDetectUpdatesAptUsesOnlyFixedArgv(t *testing.T) {
	t.Parallel()

	runner := aptRunner(t)
	adapter := newTestAdapter(t, runner, testOSRelease(t, "ID=ubuntu\nVERSION_ID=\"24.04\"\n"))
	snapshot, err := adapter.DetectUpdates(context.Background(), 16)
	if err != nil {
		t.Fatalf("DetectUpdates: %v", err)
	}
	if snapshot.Manager != "apt" || !snapshot.Supported {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if len(snapshot.Updates) != 1 {
		t.Fatalf("updates = %d, want one", len(snapshot.Updates))
	}
	update := snapshot.Updates[0]
	if update.Name != "libssl3" || update.CurrentVersion != "3.0.2-1" ||
		update.CandidateVersion != "3.0.2-2" || !update.Security {
		t.Errorf("update = %+v", update)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("calls = %v, want probe and simulation", runner.calls)
	}
	wantProbe := []string{"apt-get", "--version"}
	wantSimulation := []string{"apt-get", "--simulate", "--quiet", "upgrade"}
	if strings.Join(runner.calls[0], "\x00") != strings.Join(wantProbe, "\x00") {
		t.Errorf("probe argv = %v", runner.calls[0])
	}
	if strings.Join(runner.calls[1], "\x00") != strings.Join(wantSimulation, "\x00") {
		t.Errorf("simulation argv = %v", runner.calls[1])
	}
	if !snapshot.MetadataCacheOnly {
		t.Error("apt detection did not report that it used the metadata cache only")
	}
	if !snapshot.Disk.Known || snapshot.Disk.FreeBytes != 123<<20 || snapshot.Disk.TotalBytes != 456<<20 {
		t.Errorf("disk = %+v", snapshot.Disk)
	}
}

func TestDetectUpdatesDNFTreatsExit100AsUpdates(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
		switch {
		case len(argv) == 2 && argv[1] == "--version":
			return []byte("4.18.0\n"), nil
		case len(argv) == 4 && argv[1] == "--quiet" && argv[2] == "--cacheonly" && argv[3] == "check-update":
			return nil, &RunError{
				Kind:   FailureExit,
				Status: 100,
				Output: []byte("kernel.x86_64 5.14.0-362.8.1.el9_3 baseos\n"),
			}
		case argv[0] == "rpm":
			return []byte("kernel\t(none):5.14.0-362.8.1.el9_3\tx86_64\n"), nil
		case len(argv) > 3 && argv[3] == "updateinfo":
			return []byte("RHSA-2026:1234 security kernel-5.14.0-362.8.1.el9_3.x86_64\n"), nil
		default:
			t.Fatalf("unexpected argv: %v", argv)
			return nil, nil
		}
	}}
	adapter := newTestAdapter(t, runner, testOSRelease(t, "ID=rocky\nVERSION_ID=\"9.3\"\n"))
	snapshot, err := adapter.DetectUpdates(context.Background(), 16)
	if err != nil {
		t.Fatalf("DetectUpdates: %v", err)
	}
	if snapshot.Manager != "dnf" || !snapshot.Supported || len(snapshot.Updates) != 1 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	update := snapshot.Updates[0]
	if update.CurrentVersion != "5.14.0-362.8.1.el9_3" || update.CandidateVersion != "5.14.0-362.8.1.el9_3" {
		t.Errorf("update versions = %+v", update)
	}
	if !update.Security || update.SecuritySource != "advisory" {
		t.Errorf("security evidence = %+v", update)
	}
	dnfCall := ""
	for _, call := range runner.calls {
		if len(call) > 2 && call[2] == "--cacheonly" {
			dnfCall = strings.Join(call, " ")
		}
	}
	if !strings.Contains(dnfCall, "--cacheonly") {
		t.Errorf("dnf was not called with --cacheonly: %v", runner.calls)
	}
}

func TestDetectUpdatesDistinguishesHostStates(t *testing.T) {
	t.Parallel()

	ubuntu := testOSRelease(t, "ID=ubuntu\n")
	cases := []struct {
		name      string
		osRelease string
		runner    *scriptedRunner
		want      error
	}{
		{
			name:      "os-release absent",
			osRelease: t.TempDir() + "/missing",
			runner:    &scriptedRunner{handle: func(context.Context, []string) ([]byte, error) { return nil, nil }},
			want:      adapters.ErrCapabilityUnavailable,
		},
		{
			name:      "manager absent",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
				return nil, &RunError{Kind: FailureNotFound, Argv: argv}
			}},
			want: adapters.ErrCapabilityUnavailable,
		},
		{
			name:      "permission denied",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
				return nil, &RunError{Kind: FailurePermission, Argv: argv}
			}},
			want: adapters.ErrPermissionDenied,
		},
		{
			name:      "restricted",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
				return nil, &RunError{Kind: FailureRestricted, Argv: argv}
			}},
			want: adapters.ErrCapabilityRestricted,
		},
		{
			name:      "locked",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
				if len(argv) == 2 && argv[1] == "--version" {
					return []byte("apt 2.8\n"), nil
				}
				return nil, &RunError{Kind: FailureLocked, Argv: argv}
			}},
			want: adapters.ErrPackageManagerLocked,
		},
		{
			name:      "metadata absent",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
				if len(argv) == 2 && argv[1] == "--version" {
					return []byte("apt 2.8\n"), nil
				}
				return nil, &RunError{Kind: FailureMetadata, Argv: argv}
			}},
			want: adapters.ErrPackageMetadataUnavailable,
		},
		{
			name:      "output too large",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
				if len(argv) == 2 && argv[1] == "--version" {
					return []byte("apt 2.8\n"), nil
				}
				return []byte(strings.Repeat("x", DefaultMaxOutputBytes+1)), nil
			}},
			want: adapters.ErrPackageOutputTooLarge,
		},
		{
			name:      "timeout",
			osRelease: ubuntu,
			runner: &scriptedRunner{handle: func(ctx context.Context, argv []string) ([]byte, error) {
				if len(argv) == 2 && argv[1] == "--version" {
					return []byte("apt 2.8\n"), nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			}},
			want: adapters.ErrPackageQueryTimeout,
		},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			adapter, err := New(Config{
				Runner:              testCase.runner,
				OSReleasePath:       testCase.osRelease,
				DiskUsage:           func(string) (uint64, uint64, error) { return 0, 0, errors.New("unknown") },
				RebootRequiredPaths: []string{t.TempDir() + "/reboot-required"},
				Limit:               16,
				Timeout:             20 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if _, detectErr := adapter.DetectUpdates(context.Background(), 16); !errors.Is(detectErr, testCase.want) {
				t.Errorf("error = %v, want %v", detectErr, testCase.want)
			}
		})
	}
}

func TestDetectUpdatesMarksAnUnknownDistributionUnsupported(t *testing.T) {
	t.Parallel()

	runner := &scriptedRunner{handle: func(_ context.Context, argv []string) ([]byte, error) {
		switch {
		case len(argv) == 2 && argv[1] == "--version":
			return []byte("apt 2.8\n"), nil
		case len(argv) == 4 && argv[3] == "upgrade":
			return []byte("Inst pkg [1] (2 repo [amd64])\n"), nil
		default:
			t.Fatalf("unexpected argv: %v", argv)
			return nil, nil
		}
	}}
	adapter := newTestAdapter(t, runner, testOSRelease(t, "ID=plan9\n"))
	snapshot, err := adapter.DetectUpdates(context.Background(), 16)
	if err != nil {
		t.Fatalf("DetectUpdates: %v", err)
	}
	if snapshot.Supported {
		t.Error("an unknown distribution was reported as supported")
	}
	if snapshot.Manager != "apt" || len(snapshot.Updates) != 1 {
		t.Errorf("snapshot = %+v", snapshot)
	}
}

func TestDetectUpdatesReadsRebootRequiredAndDisk(t *testing.T) {
	t.Parallel()

	rebootPath := t.TempDir() + "/reboot-required"
	if err := writeFile(rebootPath, "*** System restart required ***\n"); err != nil {
		t.Fatalf("write reboot marker: %v", err)
	}
	runner := aptRunner(t)
	adapter, err := New(Config{
		Runner:              runner,
		OSReleasePath:       testOSRelease(t, "ID=debian\nVERSION_ID=\"12\"\n"),
		DiskUsage:           func(string) (uint64, uint64, error) { return 100, 200, nil },
		RebootRequiredPaths: []string{rebootPath},
		Limit:               16,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	snapshot, err := adapter.DetectUpdates(context.Background(), 16)
	if err != nil {
		t.Fatalf("DetectUpdates: %v", err)
	}
	if !snapshot.RebootRequired || snapshot.RebootRequiredSource != "reboot_required_file" {
		t.Errorf("reboot = %t/%q", snapshot.RebootRequired, snapshot.RebootRequiredSource)
	}
}

func TestDetectUpdatesNeverRunsAWriteCommand(t *testing.T) {
	t.Parallel()

	runner := aptRunner(t)
	adapter := newTestAdapter(t, runner, testOSRelease(t, "ID=ubuntu\n"))
	if _, err := adapter.DetectUpdates(context.Background(), 16); err != nil {
		t.Fatalf("DetectUpdates: %v", err)
	}
	for _, call := range runner.calls {
		joined := strings.ToLower(strings.Join(call, " "))
		for _, forbidden := range []string{"install", "remove", "purge", "dist-upgrade", "full-upgrade",
			"makecache", "update", "sh -c", "/bin/sh", "/bin/bash", "autoremove"} {
			// `--version`, `--simulate` and `upgrade` are the only allowed manager verbs; the
			// substring check is deliberately broad so a future edit is caught.
			if strings.Contains(joined, forbidden) && !strings.Contains(joined, "--simulate upgrade") {
				t.Errorf("argv %v contains a write/refresh command fragment %q", call, forbidden)
			}
		}
	}
}
