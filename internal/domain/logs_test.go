package domain

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestNormalizeLogQueryAppliesTheDocumentedDefaults proves a minimal query becomes a bounded
// query with a resolved window rather than an unbounded read.
func TestNormalizeLogQueryAppliesTheDocumentedDefaults(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	normalized, err := (LogQuery{
		NodeID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
	}).Normalize(now)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if normalized.Lines != DefaultLogLines {
		t.Errorf("lines = %d, want %d", normalized.Lines, DefaultLogLines)
	}
	if normalized.MaxBytes != MaxLogBytes {
		t.Errorf("max bytes = %d, want %d", normalized.MaxBytes, MaxLogBytes)
	}
	if !normalized.EffectiveUntil.Equal(now) {
		t.Errorf("until = %s, want %s", normalized.EffectiveUntil, now)
	}
	if !normalized.EffectiveSince.Equal(now.Add(-DefaultLogWindow)) {
		t.Errorf("since = %s, want %s", normalized.EffectiveSince, now.Add(-DefaultLogWindow))
	}
}

// TestNormalizeLogQueryRefusesEveryUnboundedShape covers the line, byte, window and source
// bounds the acceptance criteria name directly.
func TestNormalizeLogQueryRefusesEveryUnboundedShape(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	base := LogQuery{
		NodeID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Source: contract.LogSourceKindDocker,
		Target: "nginx",
	}
	cases := []struct {
		name   string
		mutate func(*LogQuery)
	}{
		{name: "unknown source", mutate: func(q *LogQuery) { q.Source = "syslog" }},
		{name: "missing target", mutate: func(q *LogQuery) { q.Target = "" }},
		{name: "too many lines", mutate: func(q *LogQuery) { q.Lines = MaxLogLines + 1 }},
		{name: "too few bytes", mutate: func(q *LogQuery) { q.MaxBytes = MinLogBytes - 1 }},
		{name: "too many bytes", mutate: func(q *LogQuery) { q.MaxBytes = MaxLogBytes + 1 }},
		{name: "window too wide", mutate: func(q *LogQuery) {
			since := now.Add(-2 * time.Hour)
			q.Since = &since
		}},
		{name: "until in the future", mutate: func(q *LogQuery) {
			until := now.Add(2 * time.Hour)
			q.Until = &until
		}},
		{name: "since after until", mutate: func(q *LogQuery) {
			since := now.Add(time.Minute)
			q.Since = &since
		}},
		{name: "file with a client path", mutate: func(q *LogQuery) {
			q.Source = contract.LogSourceKindFile
			q.SourceID = "source-1"
		}},
		{name: "file without a source id", mutate: func(q *LogQuery) {
			q.Source = contract.LogSourceKindFile
			q.Target = ""
		}},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			query := base
			testCase.mutate(&query)
			if _, err := query.Normalize(now); err == nil {
				t.Fatalf("%s was accepted", testCase.name)
			} else if !errors.Is(err, ErrLogQueryInvalid) && !errors.Is(err, ErrLogSourceInvalid) {
				t.Errorf("error = %v, want a bounded-query error", err)
			}
		})
	}
}

// TestValidateLogTargetRejectsTraversalAndUnsafeShapes proves a registration cannot become a
// path traversal or a shell-shaped target before the Agent ever sees it.
func TestValidateLogTargetRejectsTraversalAndUnsafeShapes(t *testing.T) {
	t.Parallel()
	invalid := []struct {
		kind   contract.LogSourceKind
		target string
	}{
		{contract.LogSourceKindFile, "../etc/passwd"},
		{contract.LogSourceKindFile, "/etc/passwd"},
		{contract.LogSourceKindFile, "app/../../etc/passwd"},
		{contract.LogSourceKindFile, "app//nginx.log"},
		{contract.LogSourceKindFile, "."},
		{contract.LogSourceKindFile, `app\nginx.log`},
		{contract.LogSourceKindDocker, "nginx; rm -rf /"},
		{contract.LogSourceKindDocker, "../nginx"},
		{contract.LogSourceKindJournal, "nginx.service --all"},
		{contract.LogSourceKindJournal, "../../etc/shadow"},
	}
	for _, candidate := range invalid {
		if err := ValidateLogTarget(candidate.kind, candidate.target); err == nil {
			t.Errorf("target %q for %s was accepted", candidate.target, candidate.kind)
		}
	}
	valid := []struct {
		kind   contract.LogSourceKind
		target string
	}{
		{contract.LogSourceKindFile, "nginx/access.log"},
		{contract.LogSourceKindFile, "app-2026.log"},
		{contract.LogSourceKindDocker, "nginx-1"},
		{contract.LogSourceKindJournal, "nginx.service"},
		{contract.LogSourceKindJournal, "user@1000.service"},
	}
	for _, candidate := range valid {
		if err := ValidateLogTarget(candidate.kind, candidate.target); err != nil {
			t.Errorf("target %q for %s was refused: %v", candidate.target, candidate.kind, err)
		}
	}
}

// TestIsKnownLogSourceKindIsTotal proves an undeclared value cannot be mistaken for a source.
func TestIsKnownLogSourceKindIsTotal(t *testing.T) {
	t.Parallel()
	for _, kind := range contract.LogSourceKindValues {
		if !IsKnownLogSourceKind(kind) {
			t.Errorf("declared kind %q is not known", kind)
		}
	}
	if IsKnownLogSourceKind("syslog") {
		t.Error("an undeclared kind is known")
	}
}
