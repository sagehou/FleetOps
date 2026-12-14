package systemd_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/host/systemd"
)

// recordingRunner records fixed argv and returns a configured outcome.
type recordingRunner struct {
	calls  [][]string
	output []byte
	err    error
}

func (r *recordingRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), argv...))
	return r.output, r.err
}

func newLifecycle(t *testing.T, runner systemd.Runner, patterns ...string) *systemd.Lifecycle {
	t.Helper()
	lifecycle, err := systemd.NewLifecycle(systemd.Config{
		Runner:     runner,
		Patterns:   patterns,
		RuntimeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("build lifecycle: %v", err)
	}
	return lifecycle
}

// TestLifecycleUsesAFixedArgvAndRegisteredScope proves the only variable part is a unit name
// already inside the operator's registration.
func TestLifecycleUsesAFixedArgvAndRegisteredScope(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{}
	lifecycle := newLifecycle(t, runner, "nginx.*")
	if err := lifecycle.RestartUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"}); err != nil {
		t.Fatalf("restart: %v", err)
	}
	want := []string{"restart", "--no-ask-password", "--", "nginx.service"}
	if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0], want) {
		t.Fatalf("calls = %v, want %v", runner.calls, want)
	}
}

// TestLifecycleRefusesUnitsOutsideTheRegistration keeps the lifecycle scope identical to the
// inventory scope instead of a second, wider one.
func TestLifecycleRefusesUnitsOutsideTheRegistration(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{}
	lifecycle := newLifecycle(t, runner, "nginx.*")
	err := lifecycle.StartUnit(context.Background(), adapters.UnitRef{Name: "ssh.service"})
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("an unregistered unit reached the runner: %v", runner.calls)
	}
}

// TestLifecycleRefusesUnsafeUnitNames refuses traversal and option-shaped names before the
// runner sees them.
func TestLifecycleRefusesUnsafeUnitNames(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{}
	lifecycle := newLifecycle(t, runner, "nginx.*")
	for _, name := range []string{"", "../nginx.service", "-nginx.service", "nginx.socket"} {
		err := lifecycle.StopUnit(context.Background(), adapters.UnitRef{Name: name})
		if !errors.Is(err, adapters.ErrDenied) {
			t.Errorf("unit %q: err = %v, want ErrDenied", name, err)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("unsafe names reached the runner: %v", runner.calls)
	}
}

// TestLifecycleClassifiesRunnerFailures keeps a permission problem distinct from a unit-level
// refusal, which calls for different operator action.
func TestLifecycleClassifiesRunnerFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		kind systemd.FailureKind
		want error
	}{
		{"permission", systemd.FailurePermission, adapters.ErrPermissionDenied},
		{"unavailable", systemd.FailureNotFound, adapters.ErrCapabilityUnavailable},
		{"restricted", systemd.FailureRestricted, adapters.ErrCapabilityRestricted},
		{"definite rejection", systemd.FailureExit, adapters.ErrOperationRejected},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &recordingRunner{err: &systemd.RunError{Kind: testCase.kind}}
			lifecycle := newLifecycle(t, runner, "nginx.*")
			err := lifecycle.RestartUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"})
			if !errors.Is(err, testCase.want) {
				t.Fatalf("err = %v, want %v", err, testCase.want)
			}
		})
	}
}

// TestLifecycleAdministrativeVerbsUseFixedArgv pins the #54 vocabulary: each verb is one fixed
// argv, and daemon-reload carries no unit operand at all.
func TestLifecycleAdministrativeVerbsUseFixedArgv(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		want []string
	}{
		{"enable", []string{"enable", "--no-ask-password", "--", "nginx.service"}},
		{"disable", []string{"disable", "--no-ask-password", "--", "nginx.service"}},
		{"mask", []string{"mask", "--no-ask-password", "--", "nginx.service"}},
		{"unmask", []string{"unmask", "--no-ask-password", "--", "nginx.service"}},
		{"daemon-reload", []string{"daemon-reload"}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &recordingRunner{}
			lifecycle := newLifecycle(t, runner, "nginx.*")
			var err error
			switch testCase.name {
			case "enable":
				err = lifecycle.EnableUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"})
			case "disable":
				err = lifecycle.DisableUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"})
			case "mask":
				err = lifecycle.MaskUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"})
			case "unmask":
				err = lifecycle.UnmaskUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"})
			default:
				err = lifecycle.DaemonReload(context.Background(), adapters.UnitRef{Name: "nginx.service"})
			}
			if err != nil {
				t.Fatalf("%s: %v", testCase.name, err)
			}
			if len(runner.calls) != 1 || !reflect.DeepEqual(runner.calls[0], testCase.want) {
				t.Fatalf("calls = %v, want %v", runner.calls, testCase.want)
			}
		})
	}
}

// TestLifecycleDaemonReloadRefusesAnUnregisteredUnit keeps daemon-reload from becoming an
// unscoped manager-wide entry point.
func TestLifecycleDaemonReloadRefusesAnUnregisteredUnit(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{}
	lifecycle := newLifecycle(t, runner, "nginx.*")
	if err := lifecycle.DaemonReload(context.Background(), adapters.UnitRef{Name: "ssh.service"}); !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("an unregistered unit reached the runner: %v", runner.calls)
	}
}
