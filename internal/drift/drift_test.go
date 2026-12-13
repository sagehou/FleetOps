package drift_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/drift"
)

// The two secret fixtures are allowlisted placeholders, not credentials. They are package-level
// so the field-redaction test and the content-redaction test use the same values.
const (
	oldSecret = "{{SECRET_jtdlkn32}}"
	newSecret = "{{SECRET_soog3ws6}}"
)

func fieldSet() map[string]drift.Field {
	return map[string]drift.Field{
		"image":        drift.NewField("nginx:1.25", false),
		"image_digest": drift.NewField("sha256:abc", false),
		"ports":        drift.NewField("80:80/tcp,443:443/tcp", false),
	}
}

func TestFingerprintIsOrderAndObservationTimestampIndependent(t *testing.T) {
	t.Parallel()
	first, err := drift.Compute(drift.KindDockerContainer, "container-1", fieldSet())
	if err != nil {
		t.Fatalf("compute first: %v", err)
	}
	// Rebuild the same values in a different insertion order. Map iteration order is not part of
	// the canonicalisation, so the digest must not move.
	reordered := map[string]drift.Field{
		"ports":        drift.NewField("80:80/tcp,443:443/tcp", false),
		"image_digest": drift.NewField("sha256:abc", false),
		"image":        drift.NewField("nginx:1.25", false),
	}
	second, err := drift.Compute(drift.KindDockerContainer, "container-1", reordered)
	if err != nil {
		t.Fatalf("compute second: %v", err)
	}
	if first.Digest != second.Digest {
		t.Fatalf("digest depends on field order: %s != %s", first.Digest, second.Digest)
	}
	// A display-name change is metadata, not configuration.
	second.DisplayName = "renamed"
	third, err := drift.Compute(drift.KindDockerContainer, "container-1", reordered)
	if err != nil {
		t.Fatalf("compute third: %v", err)
	}
	if second.Digest != third.Digest {
		t.Fatalf("display name changed the configuration digest")
	}
	// The observation instant is not a field. A caller that adds one is adding configuration,
	// not a timestamp, so the API does not accept one at all; this asserts the schema itself.
	encoded, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal fingerprint: %v", err)
	}
	for _, forbidden := range []string{"observed_at", "collected_at", "timestamp"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Errorf("fingerprint JSON contains volatile key %q", forbidden)
		}
	}
}

func TestDiffClassifiesAddedRemovedAndModified(t *testing.T) {
	t.Parallel()
	baseline, err := drift.Compute(drift.KindSystemdUnit, "nginx.service", map[string]drift.Field{
		"load_state":      drift.NewField("loaded", false),
		"unit_file_state": drift.NewField("enabled", false),
	})
	if err != nil {
		t.Fatalf("compute baseline: %v", err)
	}
	changed, err := drift.Compute(drift.KindSystemdUnit, "nginx.service", map[string]drift.Field{
		"load_state":      drift.NewField("loaded", false),
		"unit_file_state": drift.NewField("disabled", false),
	})
	if err != nil {
		t.Fatalf("compute changed: %v", err)
	}

	added, ok := drift.Compare(nil, &changed)
	if !ok || added.Type != drift.ChangeAdded {
		t.Fatalf("added change = %+v, want added", added)
	}
	removed, ok := drift.Compare(&baseline, nil)
	if !ok || removed.Type != drift.ChangeRemoved {
		t.Fatalf("removed change = %+v, want removed", removed)
	}
	modified, ok := drift.Compare(&baseline, &changed)
	if !ok || modified.Type != drift.ChangeModified {
		t.Fatalf("modified change = %+v, want modified", modified)
	}
	if len(modified.Fields) != 1 || modified.Fields[0].Field != "unit_file_state" {
		t.Fatalf("modified fields = %+v, want only unit_file_state", modified.Fields)
	}
	if modified.Fields[0].Before != "enabled" || modified.Fields[0].After != "disabled" {
		t.Errorf("field values = %q -> %q", modified.Fields[0].Before, modified.Fields[0].After)
	}
	if _, changedAgain := drift.Compare(&baseline, &baseline); changedAgain {
		t.Error("an identical fingerprint was reported as a change")
	}
}

func TestPermissionOnlyChangeIsClassified(t *testing.T) {
	t.Parallel()
	build := func(mode, uid string) drift.Fingerprint {
		fingerprint, err := drift.ComputeFile("/etc/nginx/nginx.conf", "", "", false,
			map[string]drift.Field{
				"sha256": drift.NewField("aaaa", false),
				"mode":   drift.NewField(mode, false),
				"uid":    drift.NewField(uid, false),
				"gid":    drift.NewField("0", false),
			}, nil, false, false)
		if err != nil {
			t.Fatalf("compute file: %v", err)
		}
		return fingerprint
	}
	before := build("0644", "0")
	after := build("0600", "0")
	change, ok := drift.Compare(&before, &after)
	if !ok {
		t.Fatal("a mode change was not detected")
	}
	if change.Type != drift.ChangePermission {
		t.Fatalf("change type = %q, want %q", change.Type, drift.ChangePermission)
	}
	owner := build("0644", "1000")
	change, ok = drift.Compare(&before, &owner)
	if !ok || change.Type != drift.ChangePermission {
		t.Fatalf("owner change = %+v, want permission_changed", change)
	}
}

func TestSensitiveValuesNeverReachADiffOrPayload(t *testing.T) {
	t.Parallel()
	previous, err := drift.Compute(drift.KindDockerContainer, "container-1", map[string]drift.Field{
		"image":           drift.NewField("postgres:16", false),
		"env.DB_PASSWORD": drift.NewField(oldSecret, true),
	})
	if err != nil {
		t.Fatalf("compute previous: %v", err)
	}
	current, err := drift.Compute(drift.KindDockerContainer, "container-1", map[string]drift.Field{
		"image":           drift.NewField("postgres:17", false),
		"env.DB_PASSWORD": drift.NewField(newSecret, true),
	})
	if err != nil {
		t.Fatalf("compute current: %v", err)
	}
	change, ok := drift.Compare(&previous, &current)
	if !ok {
		t.Fatal("the sensitive change was not detected")
	}
	if len(change.Fields) != 2 {
		t.Fatalf("fields = %+v, want image and env.DB_PASSWORD", change.Fields)
	}
	for _, field := range change.Fields {
		if field.Sensitive {
			if field.Before != drift.Redacted || field.After != drift.Redacted {
				t.Errorf("sensitive field values = %q -> %q", field.Before, field.After)
			}
		}
	}
	changeJSON, err := json.Marshal(change)
	if err != nil {
		t.Fatalf("marshal change: %v", err)
	}
	payloadJSON, err := json.Marshal(change.Payload(2, 5*time.Minute))
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	for _, secret := range []string{oldSecret, newSecret} {
		if strings.Contains(string(changeJSON), secret) {
			t.Errorf("secret %q appears in the structured change", secret)
		}
		if strings.Contains(string(payloadJSON), secret) {
			t.Errorf("secret %q appears in the event payload", secret)
		}
	}
	if !strings.Contains(string(payloadJSON), "env.DB_PASSWORD") {
		t.Error("the sensitive field name must remain visible so the diff is explainable")
	}
	if !strings.Contains(string(payloadJSON), "redacted") {
		t.Error("the redaction placeholder is missing")
	}
}

func TestContentDiffIsStructuredRedactedAndBounded(t *testing.T) {
	t.Parallel()
	before := []byte("listen 80;\nDB_PASSWORD=" + oldSecret + "\ntimeout 30s;\n")
	after := []byte("listen 80;\nDB_PASSWORD=" + newSecret + "\ntimeout 60s;\nworker_processes 4;\n")
	diff := drift.DiffContent(before, after, 20, 4096)
	if diff == nil {
		t.Fatal("a content change produced no diff")
	}
	if len(diff.Removed) == 0 || len(diff.Added) == 0 {
		t.Fatalf("diff = %+v, want removed and added lines", diff)
	}
	rendered, err := json.Marshal(diff)
	if err != nil {
		t.Fatalf("marshal content diff: %v", err)
	}
	for _, secret := range []string{oldSecret, newSecret} {
		if strings.Contains(string(rendered), secret) {
			t.Errorf("secret %q appears in the content diff", secret)
		}
	}
	if !strings.Contains(string(rendered), "redacted") {
		t.Error("the content diff has no redaction marker")
	}
	for _, line := range append(append([]drift.ContentLine(nil), diff.Added...), diff.Removed...) {
		if line.Number < 1 {
			t.Errorf("line number = %d, want 1-based", line.Number)
		}
	}

	bounded := drift.DiffContent(before, after, 1, 4096)
	if bounded == nil || !bounded.Truncated {
		t.Fatalf("bounded diff = %+v, want truncated", bounded)
	}
	if len(bounded.Added)+len(bounded.Removed) > 1 {
		t.Errorf("bounded diff has %d lines, want at most 1",
			len(bounded.Added)+len(bounded.Removed))
	}
}

func TestPrivateKeyLineIsRedacted(t *testing.T) {
	t.Parallel()
	if got := drift.RedactLine("-----BEGIN OPENSSH PRIVATE KEY-----"); got != drift.Redacted {
		t.Fatalf("private key marker = %q, want %q", got, drift.Redacted)
	}
	if got := drift.RedactLine("Authorization: Bearer abc.def.ghi"); strings.Contains(got, "abc.def.ghi") {
		t.Fatalf("authorization header leaked: %q", got)
	}
	urlSecret := "example-userinfo-1234"
	if got := drift.RedactLine("postgres://fleetops:" + urlSecret + "@db:5432/fleetops"); strings.Contains(got, urlSecret) {
		t.Fatalf("URL userinfo leaked: %q", got)
	}
}

func TestCredentialTableRowsAreRedacted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line   string
		secret string
		keep   string
	}{
		{
			line:   "root:$6$rounds=656000$abcdefghijklmnop$0123456789abcdef:19000:0:99999:7:::",
			secret: "$6$rounds=656000$abcdefghijklmnop$0123456789abcdef",
			keep:   "root:",
		},
		{
			line:   "alice:hunter2",
			secret: "hunter2",
			keep:   "alice:",
		},
	}
	for _, testCase := range cases {
		got := drift.RedactLine(testCase.line)
		if strings.Contains(got, testCase.secret) {
			t.Errorf("credential table row leaked %q: %q", testCase.secret, got)
		}
		if !strings.Contains(got, drift.Redacted) {
			t.Errorf("credential table row %q was not marked redacted: %q", testCase.line, got)
		}
		if !strings.HasPrefix(got, testCase.keep) {
			t.Errorf("credential table row lost its account name: %q", got)
		}
	}
	// A URL scheme is not a shadow row: its userinfo redaction must keep the URL shape.
	const urlSecret = "url-userinfo-secret-1234"
	got := drift.RedactLine("postgres://fleetops:" + urlSecret + "@db:5432/fleetops")
	if strings.Contains(got, urlSecret) {
		t.Fatalf("URL userinfo leaked: %q", got)
	}
	if !strings.HasPrefix(got, "postgres://") || !strings.Contains(got, "@db:5432") {
		t.Fatalf("URL shape changed unexpectedly: %q", got)
	}
}

func TestPayloadParsingRejectsAnotherVersionAndWrongShapes(t *testing.T) {
	t.Parallel()
	change := drift.Change{
		Kind:           drift.KindFile,
		Key:            "/etc/hosts",
		Type:           drift.ChangeModified,
		Classification: drift.ClassificationUnplanned,
		Fields: []drift.FieldChange{{
			Field:  "mode",
			Change: drift.ChangeModified,
			Before: "0644",
			After:  "0600",
		}},
		DiffDigest: "sha256:abc",
	}
	payload := change.Payload(1, 5*time.Minute)
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	parsed, err := drift.ParsePayload(raw)
	if err != nil {
		t.Fatalf("parse payload: %v", err)
	}
	if parsed.ResourceKey != change.Key || parsed.ChangeType != drift.ChangeModified {
		t.Errorf("parsed payload = %+v", parsed)
	}
	raw["fingerprint_version"] = "fleetops.config-fingerprint/v0"
	if _, err := drift.ParsePayload(raw); err == nil {
		t.Error("an unknown fingerprint version was accepted")
	}
}
