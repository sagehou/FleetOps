package adapters

import (
	"context"
	"time"
)

// Bounded log reading (Issue #19).
//
// A log source is read-only by construction: it has one method that emits bounded lines and
// no way to write a file, signal a process or change a container. The Agent runtime enforces
// the line, byte and time bounds; a source stops as soon as emit returns an error, so a
// source cannot keep reading after the request is satisfied or canceled.

// Log source kinds. They are the same wire values as the contract vocabulary.
const (
	LogSourceDocker  = "docker"
	LogSourceJournal = "journal"
	LogSourceFile    = "file"
)

// Log read line streams.
const (
	LogStreamStdout  = "stdout"
	LogStreamStderr  = "stderr"
	LogStreamJournal = "journal"
	LogStreamFile    = "file"
)

// LogReadRequest is one bounded read.
type LogReadRequest struct {
	// Source is one of the LogSource* constants.
	Source string
	// Target is a container id or name, a journal unit or a registered relative file path.
	Target string
	// Lines is the requested line ceiling. The runtime clamps it to the accepted Agent limit.
	Lines int
	// Since and Until bound the source time. A file source has no timestamps and uses Since
	// only to decide whether an existing file should be read or only followed.
	Since time.Time
	Until time.Time
	// Follow keeps reading after the current end until the request deadline or emit error.
	Follow bool
	// MaxBytes is the byte ceiling for the whole read.
	MaxBytes int
}

// LogReadLine is one raw line from a source.
//
// Timestamp is the producer's own instant when it exists. A file line has no source time, so
// the zero value is preserved rather than replaced with the collection instant: inventing a
// time would make evidence look more precise than it is.
type LogReadLine struct {
	Timestamp time.Time
	Stream    string
	Message   string
}

// LogSource reads one bounded log excerpt.
//
// Implementations must return promptly when ctx is canceled and must stop when emit reports
// an error. They must never follow a path outside their configured root, invoke a shell or
// read a file that was not registered.
type LogSource interface {
	Read(ctx context.Context, request LogReadRequest, emit func(LogReadLine) error) error
}

// FakeLogSource is a settable LogSource for tests.
type FakeLogSource struct {
	Lines  []LogReadLine
	Err    error
	Calls  int
	Last   LogReadRequest
	StopAt int
}

// Read emits the configured lines and returns the configured error.
func (f *FakeLogSource) Read(ctx context.Context, request LogReadRequest, emit func(LogReadLine) error) error {
	f.Calls++
	f.Last = request
	for index, line := range f.Lines {
		if f.StopAt > 0 && index >= f.StopAt {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if err := emit(line); err != nil {
			return err
		}
	}
	return f.Err
}
