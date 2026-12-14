package adapters_test

import (
	"context"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// TestCapabilityInterfacesHaveNoExecSurface enforces the Issue #5 acceptance
// criterion "the Agent contains no arbitrary shell entry point".
//
// It inspects interface method sets rather than source text, so a comment cannot make
// the check pass. Methods are checked two ways: the name must not contain an
// execution verb, and a parameter must not be a raw string that could carry an argv
// or a path. Filesystem.Stat is the documented exception, because it takes a
// registered root plus a relative path and the adapter rejects an escape before
// touching the host.
func TestCapabilityInterfacesHaveNoExecSurface(t *testing.T) {
	t.Parallel()

	forbiddenWords := []string{"exec", "shell", "command", "argv", "spawn", "sudo"}

	interfaces := []reflect.Type{
		reflect.TypeOf((*adapters.OSHost)(nil)).Elem(),
		reflect.TypeOf((*adapters.DockerRuntime)(nil)).Elem(),
		reflect.TypeOf((*adapters.SystemdUnits)(nil)).Elem(),
		reflect.TypeOf((*adapters.ContainerLifecycle)(nil)).Elem(),
		reflect.TypeOf((*adapters.UnitLifecycle)(nil)).Elem(),
		reflect.TypeOf((*adapters.PackageManager)(nil)).Elem(),
		reflect.TypeOf((*adapters.Filesystem)(nil)).Elem(),
		reflect.TypeOf((*adapters.Clock)(nil)).Elem(),
	}

	for _, iface := range interfaces {
		for index := 0; index < iface.NumMethod(); index++ {
			method := iface.Method(index)
			name := strings.ToLower(method.Name)
			for _, forbidden := range forbiddenWords {
				if strings.Contains(name, forbidden) {
					t.Errorf("%s.%s looks like an execution surface", iface.Name(), method.Name)
				}
			}
			if method.Name == "Stat" {
				continue
			}
			for param := 1; param < method.Type.NumIn(); param++ {
				if method.Type.In(param).Kind() == reflect.String {
					t.Errorf("%s.%s takes a raw string parameter; use a typed value instead",
						iface.Name(), method.Name)
				}
			}
		}
	}
}

// TestObservationInterfacesAreReadOnly pins the read-only property.
//
// A mutating method here would let a collector change host state outside the
// plan/approval pipeline, which SECURITY-INVARIANTS forbids.
func TestObservationInterfacesAreReadOnly(t *testing.T) {
	t.Parallel()

	// Verbs are matched as whole words. A substring match would reject a read-only
	// name such as ListInstalled, because it contains "install", and a check that
	// fires on a legitimate method gets disabled rather than fixed.
	mutatingVerbs := []string{
		"start", "stop", "restart", "kill", "remove", "create",
		"enable", "disable", "upgrade", "install", "update", "delete", "write",
	}

	interfaces := []reflect.Type{
		reflect.TypeOf((*adapters.DockerRuntime)(nil)).Elem(),
		reflect.TypeOf((*adapters.SystemdUnits)(nil)).Elem(),
		reflect.TypeOf((*adapters.PackageManager)(nil)).Elem(),
		reflect.TypeOf((*adapters.OSHost)(nil)).Elem(),
	}

	for _, iface := range interfaces {
		for index := 0; index < iface.NumMethod(); index++ {
			methodName := iface.Method(index).Name
			for _, verb := range mutatingVerbs {
				if containsWord(methodName, verb) {
					t.Errorf("%s.%s exposes a mutating operation; lifecycle changes belong to the task pipeline",
						iface.Name(), methodName)
				}
			}
		}
	}
}

// TestLifecycleInterfacesAreFixedAndTyped pins the mutation surface: the declared start/stop/
// restart and administrative systemd verbs, one typed target, and no raw string that could carry
// a command or an Engine path.
func TestLifecycleInterfacesAreFixedAndTyped(t *testing.T) {
	t.Parallel()

	cases := []struct {
		interfaceType reflect.Type
		names         []string
		reference     reflect.Type
	}{
		{
			interfaceType: reflect.TypeOf((*adapters.ContainerLifecycle)(nil)).Elem(),
			names:         []string{"RestartContainer", "StartContainer", "StopContainer"},
			reference:     reflect.TypeOf(adapters.ContainerRef{}),
		},
		{
			interfaceType: reflect.TypeOf((*adapters.UnitLifecycle)(nil)).Elem(),
			names: []string{
				"DaemonReload", "DisableUnit", "EnableUnit", "MaskUnit",
				"RestartUnit", "StartUnit", "StopUnit", "UnmaskUnit",
			},
			reference: reflect.TypeOf(adapters.UnitRef{}),
		},
	}
	for _, testCase := range cases {
		iface := testCase.interfaceType
		if iface.NumMethod() != len(testCase.names) {
			t.Errorf("%s has %d methods, want %d", iface.Name(), iface.NumMethod(), len(testCase.names))
		}
		for index := 0; index < iface.NumMethod(); index++ {
			method := iface.Method(index)
			matched := false
			for _, name := range testCase.names {
				if method.Name == name {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("%s.%s is not a declared fixed lifecycle verb", iface.Name(), method.Name)
			}
			if method.Type.NumIn() != 2 {
				t.Errorf("%s.%s takes %d arguments, want context plus one typed reference",
					iface.Name(), method.Name, method.Type.NumIn()-1)
				continue
			}
			argument := method.Type.In(1)
			if argument != testCase.reference {
				t.Errorf("%s.%s takes %s, want %s", iface.Name(), method.Name, argument, testCase.reference)
			}
			if argument.Kind() == reflect.String {
				t.Errorf("%s.%s takes a raw string", iface.Name(), method.Name)
			}
		}
	}
}

// containsWord reports whether name contains verb as a whole word.
//
// Method names are CamelCase, so a word boundary is a transition from a lower-case or
// digit to an upper-case letter, plus the start of the name.
func containsWord(name, verb string) bool {
	lowered := strings.ToLower(name)
	for offset := 0; offset <= len(lowered)-len(verb); offset++ {
		if !strings.HasPrefix(lowered[offset:], verb) {
			continue
		}
		end := offset + len(verb)
		// The character after the verb must start a new word: end of name, or the
		// boundary between a lower-case run and an upper-case letter in the original.
		if end == len(name) || isUpper(name[end]) {
			if offset == 0 || isUpper(name[offset]) {
				return true
			}
		}
	}
	return false
}

// isUpper reports whether b is an ASCII upper-case letter.
func isUpper(b byte) bool { return b >= 'A' && b <= 'Z' }

// TestAgentPackagesImportNoExecutionPackage keeps the no-shell property true for the
// whole runtime, not only for the interfaces.
//
// A package could import os/exec and call it from a collector without changing an
// interface, so imports are parsed for every Agent file.
func TestAgentPackagesImportNoExecutionPackage(t *testing.T) {
	t.Parallel()

	forbidden := []string{"os/exec", "plugin", "syscall"}

	files := agentSourceFiles(t)
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, spec := range parsed.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				t.Fatalf("unquote import in %s: %v", file, unquoteErr)
			}
			for _, banned := range forbidden {
				if importPath == banned || strings.HasPrefix(importPath, banned+"/") {
					t.Errorf("%s imports %q; the Agent must have no execution surface", file, importPath)
				}
			}
		}
	}
}

// agentSourceFiles lists the Go files under internal/agent.
//
// It walks the tree so a newly added package is checked automatically; a hard-coded
// list would silently stop covering new files.
func agentSourceFiles(t *testing.T) []string {
	t.Helper()

	root := filepath.Join("..", "..", "agent")
	var files []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(files) == 0 {
		t.Fatal("no agent source files found; the check would pass vacuously")
	}
	return files
}

func TestFakeOSReportsConfiguredValue(t *testing.T) {
	t.Parallel()

	osHost := &adapters.FakeOS{InfoValue: adapters.OSInfo{Name: "Ubuntu", Version: "24.04", Arch: "amd64"}}
	info, err := osHost.Info(context.Background())
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.Name != "Ubuntu" {
		t.Errorf("name = %q, want Ubuntu", info.Name)
	}
	if osHost.Calls != 1 {
		t.Errorf("calls = %d, want 1", osHost.Calls)
	}
}

func TestFakeDockerReturnsContainers(t *testing.T) {
	t.Parallel()

	docker := &adapters.FakeDocker{
		VersionValue: "1.45",
		Containers: []adapters.ContainerState{
			{ID: "abc", Name: "web", Status: "running", ComposeProject: "shop"},
		},
	}

	version, err := docker.Version(context.Background())
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if version != "1.45" {
		t.Errorf("version = %q, want 1.45", version)
	}

	containers, err := docker.ListContainers(context.Background())
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 1 || containers[0].ComposeProject != "shop" {
		t.Fatalf("containers = %+v, want one container in project shop", containers)
	}
	if docker.ListCalls != 1 {
		t.Errorf("list calls = %d, want 1", docker.ListCalls)
	}
}

func TestFakeSystemdHonoursScopeLimit(t *testing.T) {
	t.Parallel()

	systemd := &adapters.FakeSystemd{Units: []adapters.UnitState{
		{Name: "nginx.service", Kind: "service"},
		{Name: "cron.timer", Kind: "timer"},
		{Name: "ssh.service", Kind: "service"},
	}}

	units, err := systemd.ListUnits(context.Background(), adapters.UnitScope{Patterns: []string{"*"}, Limit: 2})
	if err != nil {
		t.Fatalf("ListUnits: %v", err)
	}
	if len(units) != 2 {
		t.Errorf("units = %d, want 2 because the scope limit was 2", len(units))
	}
	if systemd.Queries != 1 {
		t.Errorf("queries = %d, want 1", systemd.Queries)
	}
	if len(systemd.Scopes) != 1 || systemd.Scopes[0].Limit != 2 {
		t.Errorf("scopes = %+v, want one scope with limit 2", systemd.Scopes)
	}
}

func TestFakeFilesystemRejectsUnregisteredPath(t *testing.T) {
	t.Parallel()

	files := &adapters.FakeFilesystem{
		Files: map[string]adapters.FileStat{
			"/var/log/app.log": {Path: "/var/log/app.log", Kind: adapters.FileKindRegular},
		},
		RootList: []string{"/var/log"},
	}

	if _, err := files.Stat(context.Background(), "/var/log", "/var/log/app.log"); err != nil {
		t.Fatalf("Stat registered path: %v", err)
	}
	if _, err := files.Stat(context.Background(), "/var/log", "/etc/shadow"); err == nil {
		t.Fatal("expected an unregistered path to be denied")
	}
}

func TestFakeClockAdvanceFiresWaitersInOrder(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)

	short := clock.After(context.Background(), 10*time.Second)
	long := clock.After(context.Background(), time.Minute)

	clock.Advance(30 * time.Second)

	select {
	case instant := <-short:
		if !instant.Equal(start.Add(10 * time.Second)) {
			t.Errorf("short waiter fired at %s, want %s", instant, start.Add(10*time.Second))
		}
	default:
		t.Fatal("the 10s waiter should have fired")
	}

	select {
	case instant := <-long:
		t.Fatalf("the 1m waiter fired early at %s", instant)
	default:
	}

	clock.Advance(time.Minute)
	select {
	case <-long:
	default:
		t.Fatal("the 1m waiter should have fired after advancing")
	}
}

func TestFakeClockAfterZeroIsImmediate(t *testing.T) {
	t.Parallel()

	clock := adapters.NewFakeClock(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	select {
	case <-clock.After(context.Background(), 0):
	case <-time.After(time.Second):
		t.Fatal("After(0) must fire immediately")
	}
}

func TestFakeClockReleasesWaiterOnCancel(t *testing.T) {
	t.Parallel()

	clock := adapters.NewFakeClock(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithCancel(context.Background())
	clock.After(ctx, time.Hour)
	cancel()

	// The waiter goroutine must exit, so a cancelled loop does not leave a timer
	// registered. Advancing far enough would otherwise try to notify it.
	clock.Advance(2 * time.Hour)
}

func TestHostAvailableReportsMissingCapabilities(t *testing.T) {
	t.Parallel()

	empty := adapters.Host{}
	for capability, present := range empty.Available() {
		if present {
			t.Errorf("capability %q reported present on an empty host", capability)
		}
	}

	withDocker := adapters.Host{Docker: &adapters.FakeDocker{}}
	available := withDocker.Available()
	if !available[adapters.CapabilityDocker] {
		t.Error("docker capability must report present when set")
	}
	if available[adapters.CapabilitySystemd] {
		t.Error("systemd capability must report absent when not set")
	}
}

// TestErrorSentinelsAreDistinct guards the error taxonomy: two sentinels that
// compared equal would make every caller's decision ambiguous.
func TestErrorSentinelsAreDistinct(t *testing.T) {
	t.Parallel()

	sentinels := []error{
		adapters.ErrCapabilityUnavailable,
		adapters.ErrCapabilityRestricted,
		adapters.ErrPermissionDenied,
		adapters.ErrQueryFailed,
		adapters.ErrUnsupportedVersion,
		adapters.ErrDenied,
	}
	for index, first := range sentinels {
		for second, other := range sentinels {
			if index == second {
				continue
			}
			if errors.Is(first, other) {
				t.Errorf("sentinels %d and %d are identical", index, second)
			}
		}
	}
}

// TestCapabilityStatesAreDistinctAndTotal guards the four-state taxonomy Issue #18 reports.
//
// The property that matters is not that the mapping compiles: it is that no host condition can
// collapse into another, because a restricted container reported as "unavailable" would claim the
// host has no service manager, and one reported as available would claim it runs no units.
func TestCapabilityStatesAreDistinctAndTotal(t *testing.T) {
	t.Parallel()

	cases := []struct {
		err  error
		want adapters.CapabilityState
	}{
		{nil, adapters.CapabilityStateAvailable},
		{adapters.ErrCapabilityUnavailable, adapters.CapabilityStateUnavailable},
		{adapters.ErrCapabilityRestricted, adapters.CapabilityStateRestricted},
		{adapters.ErrPermissionDenied, adapters.CapabilityStatePermissionDenied},
		{adapters.ErrQueryFailed, adapters.CapabilityStateFailed},
		{adapters.ErrUnsupportedVersion, adapters.CapabilityStateFailed},
		// An unrecognised error must never be guessed as "the host has none".
		{errors.New("unexpected"), adapters.CapabilityStateFailed},
	}
	for _, testCase := range cases {
		got := adapters.ClassifyCapabilityState(testCase.err)
		if got != testCase.want {
			t.Errorf("ClassifyCapabilityState(%v) = %q, want %q", testCase.err, got, testCase.want)
		}
	}

	// The four host conditions an operator must tell apart map to four distinct states. Several
	// unrelated errors legitimately share "failed" (a broken query and an unsupported version are
	// both failures), so the assertion is on the conditions, not on every sentinel.
	conditions := map[string]struct {
		err  error
		want adapters.CapabilityState
	}{
		"absent":     {adapters.ErrCapabilityUnavailable, adapters.CapabilityStateUnavailable},
		"restricted": {adapters.ErrCapabilityRestricted, adapters.CapabilityStateRestricted},
		"denied":     {adapters.ErrPermissionDenied, adapters.CapabilityStatePermissionDenied},
		"failed":     {adapters.ErrQueryFailed, adapters.CapabilityStateFailed},
	}
	distinct := make(map[adapters.CapabilityState]string, len(conditions))
	for name, condition := range conditions {
		got := adapters.ClassifyCapabilityState(condition.err)
		if got != condition.want {
			t.Errorf("condition %q classified as %q, want %q", name, got, condition.want)
		}
		if previous, duplicate := distinct[got]; duplicate {
			t.Errorf("conditions %q and %q both report %q", previous, name, got)
		}
		distinct[got] = name
	}

	// No non-available condition may be reported as available, which would claim the answer is
	// complete when the host never answered.
	for name, condition := range conditions {
		if adapters.ClassifyCapabilityState(condition.err) == adapters.CapabilityStateAvailable {
			t.Errorf("condition %q was reported as available", name)
		}
	}
}

// TestSystemdAdapterStaysReadOnly proves the SystemdUnits interface cannot express a mutation.
//
// The check is on the interface's method names rather than on one implementation, so a later
// adapter cannot add a Start or an Enable behind the same port.
func TestSystemdAdapterStaysReadOnly(t *testing.T) {
	t.Parallel()

	mutating := []string{"start", "stop", "restart", "reload", "enable", "disable", "mask",
		"unmask", "kill", "isolate", "set", "write", "delete", "remove", "create"}
	interfaceType := reflect.TypeOf((*adapters.SystemdUnits)(nil)).Elem()
	for index := 0; index < interfaceType.NumMethod(); index++ {
		name := strings.ToLower(interfaceType.Method(index).Name)
		for _, prefix := range mutating {
			if strings.HasPrefix(name, prefix) {
				t.Errorf("SystemdUnits exposes the mutating method %q", interfaceType.Method(index).Name)
			}
		}
	}
}

// TestAgentPackagesDoNotImportTheCommandRunner proves the one package that executes a process
// stays outside the Agent tree.
//
// Issue #18 reads systemd through a read-only adapter, and the production runner that invokes
// `systemctl` lives in internal/host/execrun, wired only by the process entrypoint. If a collector
// imported it directly, "the Agent has no execution surface" would become a claim about names
// rather than about reachability, because the import would be the whole capability.
func TestAgentPackagesDoNotImportTheCommandRunner(t *testing.T) {
	t.Parallel()

	const runner = "internal/host/execrun"
	for _, file := range agentSourceFiles(t) {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, spec := range parsed.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				t.Fatalf("unquote import in %s: %v", file, unquoteErr)
			}
			if strings.Contains(importPath, runner) {
				t.Errorf("%s imports %q; only the process entrypoint may wire the command runner",
					filepath.Base(file), importPath)
			}
		}
	}
}
