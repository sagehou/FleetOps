package watchtower

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

func logLine(t *testing.T, at, message string) LogLine {
	t.Helper()
	instant, err := time.Parse(time.RFC3339, at)
	if err != nil {
		t.Fatalf("parse fixture instant %q: %v", at, err)
	}
	return LogLine{Timestamp: instant, Message: message}
}

func TestParseSupportedLogVersions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		lines         []LogLine
		hint          string
		wantFormat    string
		wantVersion   string
		wantSupported bool
		wantDetail    string
		wantUpdates   int
		wantScans     int
		wantFailures  int
		wantImage     string
	}{
		{
			name: "logrus 1.7.1",
			lines: []LogLine{
				logLine(t, "2026-12-13T10:00:00Z", `time="2026-12-13T10:00:00Z" level=info msg="Watchtower 1.7.1"`),
				logLine(t, "2026-12-13T10:05:00Z", `time="2026-12-13T10:05:00Z" level=info msg="Found new nginx:1.27 image for web"`),
				logLine(t, "2026-12-13T10:05:01Z", `time="2026-12-13T10:05:01Z" level=info msg="Session done" Failed=0 Scanned=3 Updated=1 notify=no`),
			},
			wantFormat:    shared.LogFormatLogrusText,
			wantVersion:   "1.7.1",
			wantSupported: true,
			wantDetail:    shared.DetailWatchtowerFound,
			wantUpdates:   1,
			wantScans:     1,
			wantImage:     "nginx:1.27",
		},
		{
			name: "logrus 1.5.4 recreate lines",
			lines: []LogLine{
				logLine(t, "2026-12-13T10:00:00Z", `time="2026-12-13T10:00:00Z" level=info msg="Watchtower v1.5.4"`),
				logLine(t, "2026-12-13T10:05:00Z", `time="2026-12-13T10:05:00Z" level=info msg="Stopping /cache (abc123)"`),
				logLine(t, "2026-12-13T10:05:01Z", `time="2026-12-13T10:05:01Z" level=info msg="Creating /cache"`),
				logLine(t, "2026-12-13T10:05:02Z", `time="2026-12-13T10:05:02Z" level=info msg="Session done" Failed=0 Scanned=2 Updated=1`),
			},
			wantFormat:    shared.LogFormatLogrusText,
			wantVersion:   "1.5.4",
			wantSupported: true,
			wantDetail:    shared.DetailWatchtowerFound,
			wantUpdates:   1,
			wantScans:     1,
		},
		{
			name: "json 1.6.3",
			lines: []LogLine{
				logLine(t, "2026-12-13T10:00:00Z", `{"level":"info","msg":"Watchtower 1.6.3","time":"2026-12-13T10:00:00Z"}`),
				logLine(t, "2026-12-13T10:05:00Z", `{"level":"info","msg":"Found new redis:7 image for cache","time":"2026-12-13T10:05:00Z"}`),
				logLine(t, "2026-12-13T10:05:01Z", `{"level":"info","msg":"Session done Failed=0 Scanned=2 Updated=1","time":"2026-12-13T10:05:01Z"}`),
			},
			wantFormat:    shared.LogFormatJSON,
			wantVersion:   "1.6.3",
			wantSupported: true,
			wantDetail:    shared.DetailWatchtowerFound,
			wantUpdates:   1,
			wantScans:     1,
			wantImage:     "redis:7",
		},
		{
			name: "unknown version is not treated as a successful check",
			lines: []LogLine{
				logLine(t, "2026-12-13T10:00:00Z", `time="2026-12-13T10:00:00Z" level=info msg="Watchtower 9.9.9"`),
				logLine(t, "2026-12-13T10:05:00Z", `time="2026-12-13T10:05:00Z" level=info msg="Found new nginx:1.28 image for web"`),
				logLine(t, "2026-12-13T10:05:01Z", `time="2026-12-13T10:05:01Z" level=info msg="Session done" Failed=0 Scanned=3 Updated=1`),
			},
			wantFormat:    shared.LogFormatLogrusText,
			wantVersion:   "9.9.9",
			wantSupported: false,
			wantDetail:    shared.DetailLogVersionUnsupported,
			wantUpdates:   1,
			wantScans:     1,
			wantImage:     "nginx:1.28",
		},
		{
			name: "development banner is version-unknown",
			lines: []LogLine{
				logLine(t, "2026-12-13T10:00:00Z", `time="2026-12-13T10:00:00Z" level=info msg="Watchtower dev"`),
				logLine(t, "2026-12-13T10:05:00Z", `time="2026-12-13T10:05:00Z" level=info msg="Session done Failed=0 Scanned=3 Updated=0"`),
			},
			wantFormat:    shared.LogFormatLogrusText,
			wantVersion:   "dev",
			wantSupported: false,
			wantDetail:    shared.DetailLogVersionUnknown,
			wantScans:     1,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			result := ParseLogs(testCase.lines, testCase.hint)
			if result.Format != testCase.wantFormat {
				t.Errorf("format = %q, want %q", result.Format, testCase.wantFormat)
			}
			if result.Version != testCase.wantVersion {
				t.Errorf("version = %q, want %q", result.Version, testCase.wantVersion)
			}
			if result.Supported != testCase.wantSupported {
				t.Errorf("supported = %v, want %v", result.Supported, testCase.wantSupported)
			}
			if result.Detail != testCase.wantDetail {
				t.Errorf("detail = %q, want %q", result.Detail, testCase.wantDetail)
			}
			if len(result.Updates) != testCase.wantUpdates {
				t.Errorf("updates = %d, want %d", len(result.Updates), testCase.wantUpdates)
			}
			if len(result.Scans) != testCase.wantScans {
				t.Errorf("scans = %d, want %d", len(result.Scans), testCase.wantScans)
			}
			if len(result.Failures) != testCase.wantFailures {
				t.Errorf("failures = %d, want %d", len(result.Failures), testCase.wantFailures)
			}
			if testCase.wantImage != "" {
				if len(result.Updates) != 1 || result.Updates[0].Image != testCase.wantImage {
					t.Errorf("update images = %+v, want %q", result.Updates, testCase.wantImage)
				}
			}
			if !result.LastActivityAt.IsZero() && testCase.wantScans > 0 &&
				result.LastScanAt.IsZero() {
				t.Error("a parsed session did not set last_scan_at")
			}
		})
	}
}

func TestParseChangedFormatDoesNotFabricateUpdates(t *testing.T) {
	t.Parallel()

	lines := []LogLine{
		logLine(t, "2026-12-13T10:00:00Z", `{"level":"info","timestamp":"2026-12-13T10:00:00Z","message":"Watchtower 1.7.1"}`),
		logLine(t, "2026-12-13T10:05:00Z", `{"level":"info","timestamp":"2026-12-13T10:05:00Z","message":"Found new nginx:1.27 image for web"}`),
	}
	result := ParseLogs(lines, "")
	if result.Format != shared.LogFormatUnknown {
		t.Errorf("format = %q, want unknown", result.Format)
	}
	if result.Supported {
		t.Error("a changed format was reported as supported")
	}
	if result.Detail != shared.DetailLogFormatChanged {
		t.Errorf("detail = %q, want %q", result.Detail, shared.DetailLogFormatChanged)
	}
	if len(result.Updates) != 0 {
		t.Errorf("updates = %d, want 0: a changed format must not fabricate an update", len(result.Updates))
	}
}

func TestParseMixedFormatsIsRefused(t *testing.T) {
	t.Parallel()

	lines := []LogLine{
		logLine(t, "2026-12-13T10:00:00Z", `time="2026-12-13T10:00:00Z" level=info msg="Watchtower 1.7.1"`),
		logLine(t, "2026-12-13T10:05:00Z", `{"level":"info","msg":"Session done Failed=0 Scanned=1 Updated=0"}`),
	}
	result := ParseLogs(lines, "")
	if result.Format != shared.LogFormatUnknown || result.Supported {
		t.Errorf("format/supported = %q/%v, want unknown/false", result.Format, result.Supported)
	}
	if result.Detail != shared.DetailLogFormatChanged {
		t.Errorf("detail = %q, want %q", result.Detail, shared.DetailLogFormatChanged)
	}
}

func TestParseFailuresAndSkips(t *testing.T) {
	t.Parallel()

	lines := []LogLine{
		logLine(t, "2026-12-13T10:00:00Z", `time="2026-12-13T10:00:00Z" level=info msg="Watchtower 1.7.1"`),
		logLine(t, "2026-12-13T10:01:00Z", `time="2026-12-13T10:01:00Z" level=debug msg="Skipping web because it is not running"`),
		logLine(t, "2026-12-13T10:02:00Z", `time="2026-12-13T10:02:00Z" level=error msg="Error response from daemon: pull access denied"`),
		logLine(t, "2026-12-13T10:03:00Z", `time="2026-12-13T10:03:00Z" level=info msg="Session done" Failed=1 Scanned=2 Updated=0`),
	}
	result := ParseLogs(lines, "")
	if !result.Supported {
		t.Fatalf("supported = false, detail %q", result.Detail)
	}
	if result.Skipped != 1 {
		t.Errorf("skipped = %d, want 1", result.Skipped)
	}
	if len(result.Failures) < 1 {
		t.Fatal("a failed session was not reported")
	}
	if len(result.Scans) != 1 || result.Scans[0].Failed != 1 {
		t.Errorf("scans = %+v, want one failed scan", result.Scans)
	}
}

func TestDetectsWatchtowerByImageAndLabelOnly(t *testing.T) {
	t.Parallel()

	instances := Detect([]adapters.ContainerState{
		{ID: "one", Image: "containrrr/watchtower:1.7.1"},
		{ID: "two", Image: "ghcr.io/example/watchtower:1.7.1"},
		{ID: "three", Image: "myfork/watchtower-fork:1.7.1", Labels: map[string]string{LabelInstance: "true"}},
		{ID: "seven", Image: "myfork/watchtower-fork:1.7.1", Labels: map[string]string{LabelScope: "shop"}},
		{ID: "four", Image: "nginx:1.27", Labels: map[string]string{LabelScope: "shop"}},
		{ID: "five", Image: "nginx:1.27", Labels: map[string]string{LabelEnable: "true"}},
		{ID: "six", Image: "redis:7"},
	})
	got := make([]string, 0, len(instances))
	for _, instance := range instances {
		got = append(got, instance.ID)
	}
	if len(got) != 4 || got[0] != "one" || got[1] != "seven" || got[2] != "three" || got[3] != "two" {
		t.Errorf("detected = %v, want the four Watchtower instances only", got)
	}
}

func TestImageVersionAcceptsConcreteTagsOnly(t *testing.T) {
	t.Parallel()

	cases := []struct {
		image string
		want  string
		ok    bool
	}{
		{"containrrr/watchtower:1.7.1", "1.7.1", true},
		{"containrrr/watchtower:v1.6.3", "1.6.3", true},
		{"registry.local:5000/watchtower:1.5.4", "1.5.4", true},
		{"containrrr/watchtower:latest", "", false},
		{"containrrr/watchtower", "", false},
		{"containrrr/watchtower@sha256:abc", "", false},
		{"containrrr/watchtower:dev", "", false},
	}
	for _, testCase := range cases {
		got, ok := ImageVersion(testCase.image)
		if ok != testCase.ok || got != testCase.want {
			t.Errorf("ImageVersion(%q) = %q/%v, want %q/%v",
				testCase.image, got, ok, testCase.want, testCase.ok)
		}
	}
}

func TestNormalizeNameDropsDockerDecoration(t *testing.T) {
	t.Parallel()

	for input, want := range map[string]string{
		"/watchtower":        "watchtower",
		"Stopping":           "Stopping",
		"/web (abc123)":      "web",
		`"cache"`:            "cache",
		"  /compose_web_1  ": "compose_web_1",
	} {
		if got := NormalizeName(input); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", input, got, want)
		}
	}
}
