package watchtower

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

const testNodeID = "12345678-1234-4234-8234-123456789abc"

func fixedNow() time.Time {
	return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
}

func adapterLine(t *testing.T, at, message string) adapters.LogReadLine {
	t.Helper()
	instant, err := time.Parse(time.RFC3339, at)
	if err != nil {
		t.Fatalf("parse fixture instant %q: %v", at, err)
	}
	return adapters.LogReadLine{Timestamp: instant, Message: message}
}

func watchtowerContainer(status, health string) adapters.ContainerState {
	return adapters.ContainerState{
		ID:     "watchtower-container",
		Name:   "watchtower",
		Image:  "containrrr/watchtower:1.7.1",
		Status: status,
		Health: health,
	}
}

func webContainer(id, digest, status, health string) adapters.ContainerState {
	return adapters.ContainerState{
		ID:             id,
		Name:           "web",
		Image:          "nginx:1.27",
		ImageDigest:    digest,
		Status:         status,
		Health:         health,
		ComposeProject: "shop",
		ComposeService: "web",
	}
}

func newTestObserver(t *testing.T, docker *adapters.FakeDocker,
	logs *adapters.FakeLogSource, now time.Time) *Observer {
	t.Helper()
	observer, err := New(Config{
		Docker:              docker,
		Logs:                logs,
		Now:                 func() time.Time { return now },
		InactivityThreshold: 36 * time.Hour,
	})
	if err != nil {
		t.Fatalf("build observer: %v", err)
	}
	return observer
}

func priorWithWeb(oldDigest, oldResource string) PriorState {
	return PriorState{
		Instances: map[string]InstanceState{},
		Containers: map[string]ContainerImage{
			"compose:shop/web": {
				Key:            "compose:shop/web",
				ContainerID:    "web-old",
				ResourceID:     oldResource,
				Name:           "web",
				Image:          "nginx:1.26",
				Digest:         oldDigest,
				ComposeProject: "shop",
				ComposeService: "web",
			},
		},
		Alerts: map[string]AlertState{},
	}
}

func updateLogLines(t *testing.T, at string) []adapters.LogReadLine {
	t.Helper()
	return []adapters.LogReadLine{
		adapterLine(t, at, `time="`+at+`" level=info msg="Watchtower 1.7.1"`),
		adapterLine(t, at, `time="`+at+`" level=info msg="Found new nginx:1.27 image for web"`),
		adapterLine(t, at, `time="`+at+`" level=info msg="Session done" Failed=0 Scanned=3 Updated=1`),
	}
}

func eventOfType(events []Event, eventType contract.EventType) (Event, bool) {
	for _, event := range events {
		if event.Type == eventType {
			return event, true
		}
	}
	return Event{}, false
}

func TestObserverCorrelatesUpdateWithOldAndNewDigest(t *testing.T) {
	t.Parallel()

	now := fixedNow()
	at := "2026-12-13T11:55:00Z"
	const oldDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const newDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const oldResource = "11111111-1111-4111-8111-111111111111"
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		watchtowerContainer("running", "healthy"),
		webContainer("web-new", newDigest, "running", "healthy"),
	}}
	logs := &adapters.FakeLogSource{Lines: updateLogLines(t, at)}
	observer := newTestObserver(t, docker, logs, now)

	observation, err := observer.Observe(context.Background(), testNodeID,
		priorWithWeb(oldDigest, oldResource))
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if observation.State != adapters.CapabilityStateAvailable {
		t.Fatalf("state = %s, detail %s", observation.State, observation.Detail)
	}
	event, found := eventOfType(observation.Events, contract.EventTypeWatchtowerUpdateDetected)
	if !found {
		t.Fatalf("no update event in %+v", observation.Events)
	}
	if event.Update == nil {
		t.Fatal("update event has no payload")
	}
	payload := event.Update
	if payload.PreviousDigest != oldDigest || payload.ImageDigest != newDigest {
		t.Errorf("digests = %q -> %q, want %q -> %q",
			payload.PreviousDigest, payload.ImageDigest, oldDigest, newDigest)
	}
	wantResource := discovery.ContainerResourceID(testNodeID, "web-new")
	if payload.ContainerResourceID != wantResource {
		t.Errorf("new resource = %q, want %q", payload.ContainerResourceID, wantResource)
	}
	if payload.PreviousContainerResourceID != oldResource {
		t.Errorf("previous resource = %q, want %q", payload.PreviousContainerResourceID, oldResource)
	}
	if payload.ContainerKey != "compose:shop/web" || payload.Outcome != shared.OutcomeSucceeded {
		t.Errorf("payload = %+v", payload)
	}
	if payload.WatchtowerContainerID != "watchtower-container" {
		t.Errorf("watchtower container = %q", payload.WatchtowerContainerID)
	}
	if got := observation.Next.Containers["compose:shop/web"].LastUpdateKey; got == "" {
		t.Error("the update dedup key was not stored")
	}
	if got := observation.Next.Containers["compose:shop/web"].Digest; got != newDigest {
		t.Errorf("stored digest = %q, want %q", got, newDigest)
	}

	// The same log excerpt is read again by the next cycle. Docker's `since` is inclusive, so
	// this is the exact replay that must not become a second correlation.
	second, err := observer.Observe(context.Background(), testNodeID, observation.Next)
	if err != nil {
		t.Fatalf("second observe: %v", err)
	}
	if _, replay := eventOfType(second.Events, contract.EventTypeWatchtowerUpdateDetected); replay {
		t.Error("a replayed update log produced a second update event")
	}
}

func TestObserverDoesNotAttributeAManualDigestChange(t *testing.T) {
	t.Parallel()

	now := fixedNow()
	at := "2026-12-13T11:55:00Z"
	const oldDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const newDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		watchtowerContainer("running", "healthy"),
		webContainer("web-new", newDigest, "running", "healthy"),
	}}
	logs := &adapters.FakeLogSource{Lines: []adapters.LogReadLine{
		adapterLine(t, at, `time="`+at+`" level=info msg="Watchtower 1.7.1"`),
		adapterLine(t, at, `time="`+at+`" level=info msg="Session done" Failed=0 Scanned=2 Updated=0`),
	}}
	observer := newTestObserver(t, docker, logs, now)
	observation, err := observer.Observe(context.Background(), testNodeID,
		priorWithWeb(oldDigest, "11111111-1111-4111-8111-111111111111"))
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if _, found := eventOfType(observation.Events, contract.EventTypeWatchtowerUpdateDetected); found {
		t.Error("a digest change with no Watchtower update line was attributed to Watchtower")
	}
	if _, found := eventOfType(observation.Events, contract.EventTypeWatchtowerUpdateFailed); found {
		t.Error("a digest change with no Watchtower update line produced a failure event")
	}
}

func TestObserverReportsAvailabilityDistinctly(t *testing.T) {
	t.Parallel()

	now := fixedNow()
	oldAt := "2026-12-13T11:00:00Z"
	cases := []struct {
		name        string
		capability  adapters.DockerCapability
		containers  []adapters.ContainerState
		lines       []adapters.LogReadLine
		logErr      error
		wantState   adapters.CapabilityState
		wantDetail  string
		wantAdvance bool
	}{
		{
			name:       "docker absent",
			capability: adapters.DockerCapability{State: adapters.CapabilityStateUnavailable},
			wantState:  adapters.CapabilityStateUnavailable,
			wantDetail: shared.DetailDockerUnavailable,
		},
		{
			name:        "no watchtower",
			capability:  adapters.DockerCapability{State: adapters.CapabilityStateAvailable},
			containers:  []adapters.ContainerState{webContainer("web", "sha256:a", "running", "healthy")},
			wantState:   adapters.CapabilityStateUnavailable,
			wantDetail:  shared.DetailWatchtowerAbsent,
			wantAdvance: true,
		},
		{
			name:        "log permission denied",
			capability:  adapters.DockerCapability{State: adapters.CapabilityStateAvailable},
			containers:  []adapters.ContainerState{watchtowerContainer("running", "healthy")},
			logErr:      adapters.ErrPermissionDenied,
			wantState:   adapters.CapabilityStatePermissionDenied,
			wantDetail:  shared.DetailLogUnreadable,
			wantAdvance: true,
		},
		{
			name:       "changed format",
			capability: adapters.DockerCapability{State: adapters.CapabilityStateAvailable},
			containers: []adapters.ContainerState{watchtowerContainer("running", "healthy")},
			lines: []adapters.LogReadLine{
				adapterLine(t, oldAt, `{"level":"info","timestamp":"`+oldAt+`","message":"Watchtower 1.7.1"}`),
			},
			wantState:   adapters.CapabilityStateFailed,
			wantDetail:  shared.DetailLogFormatChanged,
			wantAdvance: true,
		},
		{
			name:       "unsupported version",
			capability: adapters.DockerCapability{State: adapters.CapabilityStateAvailable},
			containers: []adapters.ContainerState{watchtowerContainer("running", "healthy")},
			lines: []adapters.LogReadLine{
				adapterLine(t, oldAt, `time="`+oldAt+`" level=info msg="Watchtower 9.9.9"`),
			},
			wantState:   adapters.CapabilityStateUnsupportedVersion,
			wantDetail:  shared.DetailLogVersionUnsupported,
			wantAdvance: true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			logs := &adapters.FakeLogSource{Lines: testCase.lines, Err: testCase.logErr}
			docker := &adapters.FakeDocker{
				Containers:      testCase.containers,
				CapabilityValue: testCase.capability,
			}
			observer := newTestObserver(t, docker, logs, now)
			observation, err := observer.Observe(context.Background(), testNodeID, PriorState{})
			if err != nil {
				t.Fatalf("observe: %v", err)
			}
			if observation.State != testCase.wantState {
				t.Errorf("state = %s, want %s (detail %s)", observation.State, testCase.wantState, observation.Detail)
			}
			if observation.Detail != testCase.wantDetail {
				t.Errorf("detail = %q, want %q", observation.Detail, testCase.wantDetail)
			}
			if observation.Advance != testCase.wantAdvance {
				t.Errorf("advance = %v, want %v", observation.Advance, testCase.wantAdvance)
			}
			if _, found := eventOfType(observation.Events, contract.EventTypeWatchtowerUpdateDetected); found {
				t.Error("an unavailable observation fabricated an update event")
			}
		})
	}
}

func TestObserverDetectsInactivityAndRecovery(t *testing.T) {
	t.Parallel()

	now := fixedNow()
	oldAt := now.Add(-48 * time.Hour)
	oldLine := oldAt.Format(time.RFC3339)
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		watchtowerContainer("running", "healthy"),
	}}
	logs := &adapters.FakeLogSource{Lines: []adapters.LogReadLine{
		adapterLine(t, oldLine, `time="`+oldLine+`" level=info msg="Watchtower 1.7.1"`),
		adapterLine(t, oldLine, `time="`+oldLine+`" level=info msg="Session done" Failed=0 Scanned=1 Updated=0`),
	}}
	observer := newTestObserver(t, docker, logs, now)
	prior := PriorState{
		Instances: map[string]InstanceState{
			"watchtower-container": {
				ContainerID:    "watchtower-container",
				Name:           "watchtower",
				Running:        true,
				FirstSeenAt:    oldAt,
				LastActivityAt: oldAt,
				LastScanAt:     oldAt,
				LogCursor:      oldAt,
				State:          shared.StateAvailable,
				Detail:         shared.DetailWatchtowerFound,
			},
		},
		Containers: map[string]ContainerImage{},
		Alerts:     map[string]AlertState{},
	}
	first, err := observer.Observe(context.Background(), testNodeID, prior)
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if _, found := eventOfType(first.Events, contract.EventTypeWatchtowerInactive); !found {
		t.Fatalf("no inactivity event in %+v", first.Events)
	}
	alertKey := alertKeyFor("inactive", "watchtower-container", "")
	if !first.Next.Alerts[alertKey].Active {
		t.Fatal("the inactivity alert was not stored as active")
	}

	second, err := observer.Observe(context.Background(), testNodeID, first.Next)
	if err != nil {
		t.Fatalf("second observe: %v", err)
	}
	if _, found := eventOfType(second.Events, contract.EventTypeWatchtowerInactive); found {
		t.Error("an active inactivity alert was announced twice")
	}

	// A new scan line ends the inactivity condition.
	newLine := now.Add(-time.Minute).Format(time.RFC3339)
	logs.Lines = []adapters.LogReadLine{
		adapterLine(t, newLine, `time="`+newLine+`" level=info msg="Watchtower 1.7.1"`),
		adapterLine(t, newLine, `time="`+newLine+`" level=info msg="Session done" Failed=0 Scanned=1 Updated=0`),
	}
	third, err := observer.Observe(context.Background(), testNodeID, second.Next)
	if err != nil {
		t.Fatalf("third observe: %v", err)
	}
	if _, found := eventOfType(third.Events, contract.EventTypeWatchtowerActivityResumed); !found {
		t.Fatalf("no activity recovery in %+v", third.Events)
	}
	if third.Next.Alerts[alertKey].Active {
		t.Error("the inactivity alert stayed active after the recovery")
	}
}

func TestObserverDetectsExitAndRecovery(t *testing.T) {
	t.Parallel()

	now := fixedNow()
	oldAt := now.Add(-time.Hour)
	oldLine := oldAt.Format(time.RFC3339)
	exited := watchtowerContainer("exited", "")
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{exited}}
	logs := &adapters.FakeLogSource{Lines: []adapters.LogReadLine{
		adapterLine(t, oldLine, `time="`+oldLine+`" level=info msg="Watchtower 1.7.1"`),
	}}
	observer := newTestObserver(t, docker, logs, now)
	prior := PriorState{
		Instances: map[string]InstanceState{
			"watchtower-container": {
				ContainerID:    "watchtower-container",
				Name:           "watchtower",
				Running:        true,
				FirstSeenAt:    oldAt,
				LastActivityAt: oldAt,
				LogCursor:      oldAt,
				State:          shared.StateAvailable,
				Detail:         shared.DetailWatchtowerFound,
			},
		},
		Containers: map[string]ContainerImage{},
		Alerts:     map[string]AlertState{},
	}
	first, err := observer.Observe(context.Background(), testNodeID, prior)
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if _, found := eventOfType(first.Events, contract.EventTypeWatchtowerInstanceExited); !found {
		t.Fatalf("no exit event in %+v", first.Events)
	}

	docker.Containers = []adapters.ContainerState{watchtowerContainer("running", "healthy")}
	newLine := now.Add(-time.Minute).Format(time.RFC3339)
	logs.Lines = []adapters.LogReadLine{
		adapterLine(t, newLine, `time="`+newLine+`" level=info msg="Watchtower 1.7.1"`),
		adapterLine(t, newLine, `time="`+newLine+`" level=info msg="Session done" Failed=0 Scanned=1 Updated=0`),
	}
	second, err := observer.Observe(context.Background(), testNodeID, first.Next)
	if err != nil {
		t.Fatalf("second observe: %v", err)
	}
	if _, found := eventOfType(second.Events, contract.EventTypeWatchtowerInstanceRecovered); !found {
		t.Fatalf("no exit recovery in %+v", second.Events)
	}
}

func TestObserverDetectsUnhealthyAfterUpdateAndRecovery(t *testing.T) {
	t.Parallel()

	now := fixedNow()
	at := "2026-12-13T11:55:00Z"
	const oldDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const newDigest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		watchtowerContainer("running", "healthy"),
		webContainer("web-new", newDigest, "running", "unhealthy"),
	}}
	logs := &adapters.FakeLogSource{Lines: updateLogLines(t, at)}
	observer := newTestObserver(t, docker, logs, now)
	first, err := observer.Observe(context.Background(), testNodeID,
		priorWithWeb(oldDigest, "11111111-1111-4111-8111-111111111111"))
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	failed, found := eventOfType(first.Events, contract.EventTypeWatchtowerUpdateFailed)
	if !found || failed.Update == nil {
		t.Fatalf("no failed update event in %+v", first.Events)
	}
	if failed.Update.Reason != shared.ReasonUnhealthyAfterUpdate {
		t.Errorf("reason = %q, want %q", failed.Update.Reason, shared.ReasonUnhealthyAfterUpdate)
	}

	docker.Containers = []adapters.ContainerState{
		watchtowerContainer("running", "healthy"),
		webContainer("web-new", newDigest, "running", "healthy"),
	}
	second, err := observer.Observe(context.Background(), testNodeID, first.Next)
	if err != nil {
		t.Fatalf("second observe: %v", err)
	}
	if _, found := eventOfType(second.Events, contract.EventTypeWatchtowerUpdateRecovered); !found {
		t.Fatalf("no update recovery in %+v", second.Events)
	}
}

func TestObserverDockerSurfaceCannotMutateAContainer(t *testing.T) {
	t.Parallel()

	dockerType := reflect.TypeOf((*DockerSource)(nil)).Elem()
	allowed := map[string]bool{"Capability": true, "ListContainers": true}
	if dockerType.NumMethod() != len(allowed) {
		t.Fatalf("DockerSource has %d methods, want %d", dockerType.NumMethod(), len(allowed))
	}
	for index := 0; index < dockerType.NumMethod(); index++ {
		name := dockerType.Method(index).Name
		if !allowed[name] {
			t.Errorf("DockerSource exposes %q, which is not a read-only observation", name)
		}
	}
	logType := reflect.TypeOf((*LogSource)(nil)).Elem()
	if logType.NumMethod() != 1 || logType.Method(0).Name != "Read" {
		t.Errorf("LogSource methods = %v, want only Read", logType)
	}
}
