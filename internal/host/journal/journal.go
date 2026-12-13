// Package journal implements the Agent's read-only journal source (Issue #19).
//
// It invokes journalctl with a fixed argv and parses JSON output into typed lines. There is
// no shell, no caller-supplied command text and no write operation. Follow is implemented by
// polling with journald's own cursor instead of keeping a child process alive: a long-lived
// child would be a second lifecycle to supervise, and a cursor makes each poll bounded and
// restart-safe.
package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Default bounds.
const (
	// DefaultMaxOutputBytes bounds one journalctl invocation.
	DefaultMaxOutputBytes = 1 << 20
	// DefaultPollInterval is how often a followed query asks for new entries.
	DefaultPollInterval = 500 * time.Millisecond
)

// Runner executes one fixed argv and returns stdout.
//
// The production implementation lives in internal/host/execrun, the only package in the
// Agent tree that imports os/exec. A test supplies a fixture runner, so no test depends on a
// real journal or a systemd host.
type Runner interface {
	Run(ctx context.Context, argv []string) ([]byte, error)
}

// Config configures an Adapter.
type Config struct {
	// Runner is required.
	Runner Runner
	// MaxOutputBytes bounds one invocation. Zero uses DefaultMaxOutputBytes.
	MaxOutputBytes int
	// PollInterval is the follow cadence. Zero uses DefaultPollInterval.
	PollInterval time.Duration
}

// Adapter reads journal entries for one unit.
type Adapter struct {
	runner         Runner
	maxOutputBytes int
	pollInterval   time.Duration
}

var _ adapters.LogSource = (*Adapter)(nil)

// New validates the configuration.
func New(config Config) (*Adapter, error) {
	if config.Runner == nil {
		return nil, errors.New("journal adapter requires a runner")
	}
	maxOutput := config.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutputBytes
	}
	poll := config.PollInterval
	if poll <= 0 {
		poll = DefaultPollInterval
	}
	return &Adapter{runner: config.Runner, maxOutputBytes: maxOutput, pollInterval: poll}, nil
}

// Read implements adapters.LogSource.
func (a *Adapter) Read(ctx context.Context, request adapters.LogReadRequest, emit func(adapters.LogReadLine) error) error {
	if request.Source != adapters.LogSourceJournal {
		return fmt.Errorf("%w: the journal adapter only reads journal logs", adapters.ErrDenied)
	}
	unit := strings.TrimSpace(request.Target)
	if err := domain.ValidateLogTarget(contract.LogSourceKindJournal, unit); err != nil {
		return fmt.Errorf("%w: %w", adapters.ErrDenied, err)
	}
	lines := request.Lines
	if lines <= 0 {
		lines = 200
	}
	maxBytes := request.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	since := request.Since
	if since.IsZero() {
		since = time.Now().UTC().Add(-domain.DefaultLogWindow)
	}
	cursor := ""
	emittedLines := 0
	emittedBytes := 0
	for {
		argv := []string{
			"--no-pager",
			"--output=json",
			"--output-fields=__REALTIME_TIMESTAMP,MESSAGE,__CURSOR",
			"-n", strconv.Itoa(lines - emittedLines),
			"-u", unit,
		}
		if cursor != "" {
			argv = append(argv, "--after-cursor="+cursor)
		} else {
			argv = append(argv, "--since="+since.UTC().Format(time.RFC3339Nano))
			if !request.Follow && !request.Until.IsZero() {
				argv = append(argv, "--until="+request.Until.UTC().Format(time.RFC3339Nano))
			}
		}
		output, err := a.runner.Run(ctx, argv)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: journal query failed", adapters.ErrQueryFailed)
		}
		if len(output) > a.maxOutputBytes {
			return fmt.Errorf("%w: journal output exceeds the accepted bound", adapters.ErrQueryFailed)
		}
		entries, nextCursor, parseErr := parseEntries(output)
		if parseErr != nil {
			return parseErr
		}
		cursor = nextCursor
		for _, entry := range entries {
			if emittedLines >= lines || emittedBytes+len(entry.Message) > maxBytes {
				return nil
			}
			emittedLines++
			emittedBytes += len(entry.Message)
			if err := emit(entry); err != nil {
				return err
			}
		}
		if !request.Follow {
			return nil
		}
		if len(entries) > 0 {
			continue
		}
		timer := time.NewTimer(a.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// parseEntries reads journalctl's JSON-lines output.
func parseEntries(output []byte) ([]adapters.LogReadLine, string, error) {
	lines := make([]adapters.LogReadLine, 0, 32)
	cursor := ""
	for _, raw := range strings.Split(string(output), "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var record map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &record); err != nil {
			return nil, "", fmt.Errorf("%w: journal output is not JSON lines", adapters.ErrQueryFailed)
		}
		message, ok := decodeMessage(record["MESSAGE"])
		if !ok {
			continue
		}
		line := adapters.LogReadLine{
			Stream:  adapters.LogStreamJournal,
			Message: message,
		}
		if stamp, ok := decodeRealtime(record["__REALTIME_TIMESTAMP"]); ok {
			line.Timestamp = stamp
		}
		if rawCursor, present := record["__CURSOR"]; present {
			var value string
			if json.Unmarshal(rawCursor, &value) == nil && value != "" {
				cursor = value
			}
		}
		lines = append(lines, line)
	}
	return lines, cursor, nil
}

// decodeMessage accepts the string and byte-array forms journalctl uses.
func decodeMessage(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, true
	}
	var bytes []int
	if json.Unmarshal(raw, &bytes) == nil {
		buffer := make([]byte, 0, len(bytes))
		for _, value := range bytes {
			if value < 0 || value > 255 {
				return "", false
			}
			buffer = append(buffer, byte(value))
		}
		return string(buffer), true
	}
	return "", false
}

// decodeRealtime reads journald's microsecond timestamp.
func decodeRealtime(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 {
		return time.Time{}, false
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return time.Time{}, false
	}
	micros, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	if err != nil || micros <= 0 {
		return time.Time{}, false
	}
	return time.UnixMicro(micros).UTC(), true
}
