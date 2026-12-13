package journal_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/host/journal"
)

// fakeRunner records argv and returns canned output.
type fakeRunner struct {
	mu      sync.Mutex
	outputs [][]byte
	err     error
	calls   [][]string
}

func (f *fakeRunner) Run(_ context.Context, argv []string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), argv...))
	if f.err != nil {
		return nil, f.err
	}
	if len(f.outputs) == 0 {
		return nil, nil
	}
	output := f.outputs[0]
	f.outputs = f.outputs[1:]
	return output, nil
}

// TestJournalReadParsesJSONLines proves the adapter turns journald's JSON into typed lines
// with the producer's own timestamp.
func TestJournalReadParsesJSONLines(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{outputs: [][]byte{[]byte(
		`{"__REALTIME_TIMESTAMP":"1765616400000001","MESSAGE":"started","__CURSOR":"cursor-1"}` + "\n" +
			`{"__REALTIME_TIMESTAMP":"1765616401000002","MESSAGE":"ready","__CURSOR":"cursor-2"}` + "\n")}}
	adapter, err := journal.New(journal.Config{Runner: runner})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	var lines []adapters.LogReadLine
	err = adapter.Read(context.Background(), adapters.LogReadRequest{
		Source:   adapters.LogSourceJournal,
		Target:   "nginx.service",
		Lines:    10,
		MaxBytes: 1 << 20,
	}, func(line adapters.LogReadLine) error {
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if lines[0].Message != "started" || lines[0].Stream != adapters.LogStreamJournal {
		t.Errorf("first line = %+v", lines[0])
	}
	if lines[0].Timestamp.IsZero() || lines[1].Timestamp.IsZero() {
		t.Error("journal timestamps were not parsed")
	}
	if len(runner.calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(runner.calls))
	}
	argv := strings.Join(runner.calls[0], " ")
	for _, expected := range []string{"--no-pager", "--output=json", "-u nginx.service", "--since="} {
		if !strings.Contains(argv, expected) {
			t.Errorf("argv %q is missing %q", argv, expected)
		}
	}
}

// TestJournalReadFollowUsesACursor proves follow polling uses journald's cursor instead of
// replaying the same window.
func TestJournalReadFollowUsesACursor(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{outputs: [][]byte{
		[]byte(`{"__REALTIME_TIMESTAMP":"1765616400000001","MESSAGE":"first","__CURSOR":"cursor-1"}` + "\n"),
		[]byte(`{"__REALTIME_TIMESTAMP":"1765616401000002","MESSAGE":"second","__CURSOR":"cursor-2"}` + "\n"),
	}}
	adapter, err := journal.New(journal.Config{Runner: runner, PollInterval: time.Millisecond})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var lines []adapters.LogReadLine
	err = adapter.Read(ctx, adapters.LogReadRequest{
		Source:   adapters.LogSourceJournal,
		Target:   "nginx.service",
		Lines:    2,
		Follow:   true,
		MaxBytes: 1 << 20,
	}, func(line adapters.LogReadLine) error {
		lines = append(lines, line)
		if len(lines) == 2 {
			cancel()
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("read: %v", err)
	}
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if len(runner.calls) < 2 {
		t.Fatalf("calls = %d, want a second poll", len(runner.calls))
	}
	if !strings.Contains(strings.Join(runner.calls[1], " "), "--after-cursor=cursor-1") {
		t.Errorf("second argv = %v, want --after-cursor=cursor-1", runner.calls[1])
	}
}

// TestJournalReadRejectsANonUnitTarget proves a target cannot become extra argv.
func TestJournalReadRejectsANonUnitTarget(t *testing.T) {
	t.Parallel()
	adapter, err := journal.New(journal.Config{Runner: &fakeRunner{}})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	err = adapter.Read(context.Background(), adapters.LogReadRequest{
		Source: adapters.LogSourceJournal,
		Target: "nginx.service --all",
		Lines:  10,
	}, func(adapters.LogReadLine) error { return nil })
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("error = %v, want ErrDenied", err)
	}
}

// TestJournalReadMapsARunnerFailure proves a journald failure is a query failure, not an
// empty log.
func TestJournalReadMapsARunnerFailure(t *testing.T) {
	t.Parallel()
	adapter, err := journal.New(journal.Config{Runner: &fakeRunner{err: errors.New("no bus")}})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	err = adapter.Read(context.Background(), adapters.LogReadRequest{
		Source: adapters.LogSourceJournal,
		Target: "nginx.service",
		Lines:  10,
	}, func(adapters.LogReadLine) error { return nil })
	if !errors.Is(err, adapters.ErrQueryFailed) {
		t.Fatalf("error = %v, want ErrQueryFailed", err)
	}
}
