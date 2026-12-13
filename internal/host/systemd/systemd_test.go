package systemd_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/host/systemd"
)

// fixtureRunner answers the adapter's fixed argv from a script.
//
// It records every call so a test can assert both what was asked and what was never asked: the
// "no sensitive property" guarantee is a property of the request, not of the parser, so it has
// to be checked on the argv.
type fixtureRunner struct {
	// versionError is returned for the `--version` probe.
	versionError error
	// listOutput maps a unit pattern to its `list-units` output.
	listOutput map[string]string
	// showOutput is returned for every `show` call.
	showOutput string
	// listError and showError override the corresponding call's result.
	listError error
	showError error
	// calls records every argv in order.
	calls [][]string
}

// Run implements systemd.Runner.
func (f *fixtureRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), argv...))
	switch {
	case len(argv) == 1 && argv[0] == "--version":
		if f.versionError != nil {
			return nil, f.versionError
		}
		return []byte("systemd 255 (255.4-1)\n"), nil
	case len(argv) > 0 && argv[0] == "list-units":
		if f.listError != nil {
			return nil, f.listError
		}
		pattern := argv[len(argv)-1]
		return []byte(f.listOutput[pattern]), nil
	case len(argv) > 0 && argv[0] == "show":
		if f.showError != nil {
			return nil, f.showError
		}
		return []byte(f.showOutput), nil
	default:
		return nil, fmt.Errorf("unexpected argv %v", argv)
	}
}

// newAdapter builds an adapter against a fixture host.
func newAdapter(t *testing.T, runner *fixtureRunner, patterns ...string) *systemd.Adapter {
	t.Helper()
	if len(patterns) == 0 {
		patterns = []string{"nginx.*"}
	}
	adapter, err := systemd.New(systemd.Config{
		Runner:     runner,
		Patterns:   patterns,
		RuntimeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("build adapter: %v", err)
	}
	return adapter
}

// TestListUnitsReportsServiceAndTimerState proves the adapter maps one `show` batch into typed
// Service and Timer state, including the trigger instants.
func TestListUnitsReportsServiceAndTimerState(t *testing.T) {
	t.Parallel()

	runner := &fixtureRunner{
		listOutput: map[string]string{
			"nginx.*": "nginx.service loaded active running A web server\n" +
				"nginx-reload.timer loaded active waiting Periodic reload\n",
		},
		// The timestamp values are exactly what `systemctl show --timestamp=us+utc` prints for
		// these properties: systemd formats a wall-clock usec property through strftime and
		// appends the microseconds and the literal zone. A fixture in any other shape would let
		// the parser drift away from the host without a test failing.
		showOutput: strings.Join([]string{
			"Id=nginx.service",
			"LoadState=loaded",
			"ActiveState=active",
			"SubState=running",
			"UnitFileState=enabled",
			"ExecMainStartTimestamp=Sun 2026-03-01 11:00:00.250000 UTC",
			"",
			"Id=nginx-reload.timer",
			"LoadState=loaded",
			"ActiveState=active",
			"SubState=waiting",
			"UnitFileState=enabled",
			"LastTriggerUSec=Sun 2026-03-01 11:53:20.000000 UTC",
			"NextElapseUSecRealtime=Sun 2026-03-01 12:30:00.000000 UTC",
			"",
		}, "\n"),
	}
	adapter := newAdapter(t, runner)

	units, err := adapter.ListUnits(context.Background(), adapters.UnitScope{})
	if err != nil {
		t.Fatalf("ListUnits: %v", err)
	}
	if len(units) != 2 {
		t.Fatalf("units = %d, want 2", len(units))
	}
	byName := make(map[string]adapters.UnitState, len(units))
	for _, unit := range units {
		byName[unit.Name] = unit
	}

	service, ok := byName["nginx.service"]
	if !ok {
		t.Fatalf("no nginx.service in %v", units)
	}
	if service.Kind != "service" {
		t.Errorf("nginx.service kind = %q, want service", service.Kind)
	}
	if service.ActiveState != "active" || service.SubState != "running" ||
		service.LoadState != "loaded" || service.UnitFileState != "enabled" {
		t.Errorf("service state = %+v, want active/running/loaded/enabled", service)
	}
	wantServiceStart := time.Date(2026, 3, 1, 11, 0, 0, 250000000, time.UTC)
	if !service.LastTrigger.Equal(wantServiceStart) {
		t.Errorf("service last trigger = %s, want %s", service.LastTrigger, wantServiceStart)
	}
	if !service.NextTrigger.IsZero() {
		t.Errorf("service has a next trigger %s, but a Service has no schedule", service.NextTrigger)
	}

	timer, ok := byName["nginx-reload.timer"]
	if !ok {
		t.Fatalf("no nginx-reload.timer in %v", units)
	}
	if timer.Kind != "timer" {
		t.Errorf("nginx-reload.timer kind = %q, want timer", timer.Kind)
	}
	wantLastTrigger := time.Date(2026, 3, 1, 11, 53, 20, 0, time.UTC)
	wantNextTrigger := time.Date(2026, 3, 1, 12, 30, 0, 0, time.UTC)
	if !timer.LastTrigger.Equal(wantLastTrigger) {
		t.Errorf("timer last trigger = %s, want %s", timer.LastTrigger, wantLastTrigger)
	}
	if !timer.NextTrigger.Equal(wantNextTrigger) {
		t.Errorf("timer next trigger = %s, want %s", timer.NextTrigger, wantNextTrigger)
	}
}

// TestListUnitsNeverRequestsSensitiveProperties proves the adapter does not ask for a unit
// Description, an environment block, a command line or any credential-bearing property.
//
// The assertion is on the argv because that is the only place the guarantee can hold: a filter
// applied after `systemctl show` returned everything would still have put the data in the Agent's
// memory and its logs.
func TestListUnitsNeverRequestsSensitiveProperties(t *testing.T) {
	t.Parallel()

	runner := &fixtureRunner{
		listOutput: map[string]string{"nginx.*": "nginx.service loaded active running A web server\n"},
		showOutput: "Id=nginx.service\nActiveState=active\n",
	}
	adapter := newAdapter(t, runner)
	if _, err := adapter.ListUnits(context.Background(), adapters.UnitScope{}); err != nil {
		t.Fatalf("ListUnits: %v", err)
	}

	sensitive := []string{
		"Description", "Environment", "EnvironmentFile", "ExecStart", "ExecStartPre",
		"ExecStop", "ExecReload", "Documentation", "User", "Group", "SupplementaryGroups",
		"LoadCredential", "SetCredential", "PassEnvironment", "StandardInput",
	}
	var showArgs []string
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "show" {
			showArgs = append(showArgs, strings.Join(call, " "))
		}
	}
	if len(showArgs) == 0 {
		t.Fatal("the adapter never issued a show call")
	}
	for _, joined := range showArgs {
		for _, property := range sensitive {
			if strings.Contains(joined, property) {
				t.Errorf("show argv requests sensitive property %q: %s", property, joined)
			}
		}
	}
}

// TestListUnitsDistinguishesTheFourHostStates proves the four availability conditions stay
// distinct instead of collapsing into an empty list.
func TestListUnitsDistinguishesTheFourHostStates(t *testing.T) {
	t.Parallel()

	notFound := &systemd.RunError{Kind: systemd.FailureNotFound, Status: 127}
	denied := &systemd.RunError{Kind: systemd.FailurePermission, Status: 1}
	failed := &systemd.RunError{Kind: systemd.FailureExit, Status: 1}

	cases := []struct {
		name  string
		build func(t *testing.T, runner *fixtureRunner) *systemd.Adapter
		want  error
	}{
		{
			name: "systemd absent",
			build: func(t *testing.T, runner *fixtureRunner) *systemd.Adapter {
				runner.versionError = notFound
				return adapterWithRuntimeDir(t, runner, t.TempDir()+"/absent")
			},
			want: adapters.ErrCapabilityUnavailable,
		},
		{
			name: "container restricted",
			build: func(t *testing.T, runner *fixtureRunner) *systemd.Adapter {
				// The tools answer, so the host is not without systemd; the manager is simply
				// unreachable, which is what a container without the host's bus looks like.
				return adapterWithRuntimeDir(t, runner, t.TempDir()+"/absent")
			},
			want: adapters.ErrCapabilityRestricted,
		},
		{
			name: "permission denied",
			build: func(t *testing.T, runner *fixtureRunner) *systemd.Adapter {
				runner.listError = denied
				return newAdapter(t, runner)
			},
			want: adapters.ErrPermissionDenied,
		},
		{
			name: "query failed",
			build: func(t *testing.T, runner *fixtureRunner) *systemd.Adapter {
				runner.listError = failed
				return newAdapter(t, runner)
			},
			want: adapters.ErrQueryFailed,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			runner := &fixtureRunner{}
			adapter := testCase.build(t, runner)
			units, err := adapter.ListUnits(context.Background(), adapters.UnitScope{})
			if !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want it to wrap %v", err, testCase.want)
			}
			if units != nil {
				t.Errorf("units = %v, want nil so a failure is never read as an empty host", units)
			}
			if state := adapters.ClassifyCapabilityState(err); state == adapters.CapabilityStateAvailable {
				t.Errorf("state = %q for a failed query", state)
			}
		})
	}
}

// adapterWithRuntimeDir builds an adapter whose runtime directory does not exist.
func adapterWithRuntimeDir(t *testing.T, runner *fixtureRunner, runtimeDir string) *systemd.Adapter {
	t.Helper()
	adapter, err := systemd.New(systemd.Config{
		Runner:     runner,
		Patterns:   []string{"nginx.*"},
		RuntimeDir: runtimeDir,
	})
	if err != nil {
		t.Fatalf("build adapter: %v", err)
	}
	return adapter
}

// TestListUnitsRefusesAPatternOutsideTheRegistration proves the registered scope is a boundary
// and not a default.
func TestListUnitsRefusesAPatternOutsideTheRegistration(t *testing.T) {
	t.Parallel()

	runner := &fixtureRunner{}
	adapter := newAdapter(t, runner, "nginx.*")

	_, err := adapter.ListUnits(context.Background(), adapters.UnitScope{
		Patterns: []string{"nginx.*", "sshd.*"},
	})
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("error = %v, want ErrDenied for an unregistered pattern", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("the adapter ran %d commands before refusing the scope", len(runner.calls))
	}
}

// TestListUnitsAcceptsANarrowedScope proves a caller may ask for a subset of the registration.
func TestListUnitsAcceptsANarrowedScope(t *testing.T) {
	t.Parallel()

	runner := &fixtureRunner{
		listOutput: map[string]string{"nginx.*": "nginx.service loaded active running A web server\n"},
		showOutput: "Id=nginx.service\nActiveState=active\n",
	}
	adapter := newAdapter(t, runner, "nginx.*", "certbot.*")

	if _, err := adapter.ListUnits(context.Background(), adapters.UnitScope{
		Patterns: []string{"nginx.*"},
	}); err != nil {
		t.Fatalf("ListUnits with a narrowed scope: %v", err)
	}
	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == "list-units" {
			if pattern := call[len(call)-1]; pattern != "nginx.*" {
				t.Errorf("queried pattern %q, want only the narrowed nginx.*", pattern)
			}
		}
	}
}

// TestNewRejectsAnUnboundedRegistration proves an unbounded scope cannot be constructed.
func TestNewRejectsAnUnboundedRegistration(t *testing.T) {
	t.Parallel()

	for _, pattern := range []string{"*", "*.service", "?", "-x.service", "../etc/passwd", "", "ngin x.*"} {
		if _, err := systemd.New(systemd.Config{
			Runner:   &fixtureRunner{},
			Patterns: []string{pattern},
		}); err == nil {
			t.Errorf("New accepted the unbounded or unsafe pattern %q", pattern)
		}
	}
	if _, err := systemd.New(systemd.Config{Runner: &fixtureRunner{}}); err == nil {
		t.Error("New accepted an empty registration")
	}
}

// TestListUnitsHonoursTheLimit proves one query cannot return more units than allowed.
func TestListUnitsHonoursTheLimit(t *testing.T) {
	t.Parallel()

	var list strings.Builder
	for index := 0; index < 10; index++ {
		fmt.Fprintf(&list, "unit-%d.service loaded active running A unit\n", index)
	}
	runner := &fixtureRunner{
		listOutput: map[string]string{"nginx.*": list.String()},
		showOutput: "Id=unit-0.service\nActiveState=active\n\n" +
			"Id=unit-1.service\nActiveState=active\n",
	}
	adapter := newAdapter(t, runner)

	units, err := adapter.ListUnits(context.Background(), adapters.UnitScope{Limit: 2})
	if err != nil {
		t.Fatalf("ListUnits: %v", err)
	}
	if len(units) > 2 {
		t.Errorf("units = %d, want at most 2", len(units))
	}
}

// TestListUnitsRejectsMalformedShowOutput proves a broken response is an error, not a partial
// answer that looks like a host with fewer units.
func TestListUnitsRejectsMalformedShowOutput(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		output string
	}{
		{"line without a separator", "Id=nginx.service\nActiveState active\n"},
		{"record without an id", "ActiveState=active\n"},
		{"duplicate property", "Id=nginx.service\nActiveState=active\nActiveState=failed\n"},
		{"undeclared unit kind", "Id=nginx.socket\nActiveState=active\n"},
		{"unit name with a path", "Id=../../etc/passwd.service\nActiveState=active\n"},
		{"duplicate unit", "Id=nginx.service\nActiveState=active\n\nId=nginx.service\nActiveState=failed\n"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			runner := &fixtureRunner{
				listOutput: map[string]string{"nginx.*": "nginx.service loaded active running A unit\n"},
				showOutput: testCase.output,
			}
			adapter := newAdapter(t, runner)
			if _, err := adapter.ListUnits(context.Background(), adapters.UnitScope{}); !errors.Is(err, adapters.ErrQueryFailed) {
				t.Errorf("error = %v, want ErrQueryFailed", err)
			}
		})
	}
}

// TestListUnitsRejectsOversizedOutput proves one huge response cannot exhaust the Agent.
func TestListUnitsRejectsOversizedOutput(t *testing.T) {
	t.Parallel()

	oversized := "Id=nginx.service\nActiveState=" + strings.Repeat("a", 2048) + "\n"
	adapter, err := systemd.New(systemd.Config{
		Runner: &fixtureRunner{
			listOutput: map[string]string{"nginx.*": "nginx.service loaded active running A unit\n"},
			showOutput: oversized,
		},
		Patterns:       []string{"nginx.*"},
		RuntimeDir:     t.TempDir(),
		MaxOutputBytes: 256,
	})
	if err != nil {
		t.Fatalf("build adapter: %v", err)
	}
	if _, err := adapter.ListUnits(context.Background(), adapters.UnitScope{}); !errors.Is(err, adapters.ErrQueryFailed) {
		t.Errorf("error = %v, want ErrQueryFailed for oversized output", err)
	}
}

// TestListUnitsStopsOnCancellation proves a cancelled context does no host work.
func TestListUnitsStopsOnCancellation(t *testing.T) {
	t.Parallel()

	runner := &fixtureRunner{}
	adapter := newAdapter(t, runner)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := adapter.ListUnits(ctx, adapters.UnitScope{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if len(runner.calls) != 0 {
		t.Errorf("the adapter ran %d commands after cancellation", len(runner.calls))
	}
}

// TestListUnitsReportsAnEmptyScopeWithoutInventingUnits proves a host that answers with no
// matching unit yields an empty, non-nil, error-free result.
func TestListUnitsReportsAnEmptyScopeWithoutInventingUnits(t *testing.T) {
	t.Parallel()

	runner := &fixtureRunner{listOutput: map[string]string{}}
	adapter := newAdapter(t, runner)

	units, err := adapter.ListUnits(context.Background(), adapters.UnitScope{})
	if err != nil {
		t.Fatalf("ListUnits: %v", err)
	}
	if units == nil {
		t.Error("units = nil, want an empty slice so the host's answer is distinguishable")
	}
	if len(units) != 0 {
		t.Errorf("units = %v, want none", units)
	}
}

// TestAdapterScopeReportsTheRegistration proves a caller can read back what was registered.
func TestAdapterScopeReportsTheRegistration(t *testing.T) {
	t.Parallel()

	adapter := newAdapter(t, &fixtureRunner{}, "nginx.*", "certbot.*", "nginx.*")
	scope := adapter.Scope()
	if len(scope.Patterns) != 2 {
		t.Errorf("scope patterns = %v, want the two distinct registrations", scope.Patterns)
	}
}
