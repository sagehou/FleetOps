package domain

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Bounded log access (Issue #19).
//
// A log query is an interactive read, not a collection stream: it is bounded by lines, bytes,
// a time window, a deadline and a per-principal concurrency slot, and its content is never
// stored in SQLite. The types in this file are the shared vocabulary of the REST adapter, the
// Control Plane service and the Agent. They deliberately carry no transport detail: an HTTP
// handler, a WebSocket frame and an Agent chunk all describe the same LogLine.

// LogSourceKind is the source vocabulary generated from the contract.
type LogSourceKind = contract.LogSourceKind

// LogStreamName is the output-stream vocabulary generated from the contract.
type LogStreamName = contract.LogStreamName

// Log source kinds. They are aliases of the generated contract vocabulary so a new wire value
// cannot drift from the schema.
const (
	LogSourceKindDocker  = contract.LogSourceKindDocker
	LogSourceKindJournal = contract.LogSourceKindJournal
	LogSourceKindFile    = contract.LogSourceKindFile
)

// Log stream names.
const (
	LogStreamStdout  = contract.LogStreamNameStdout
	LogStreamStderr  = contract.LogStreamNameStderr
	LogStreamJournal = contract.LogStreamNameJournal
	LogStreamFile    = contract.LogStreamNameFile
)

// Limits. The Control Plane enforces every one of them server-side; the Agent additionally
// clamps a request to the limits in its accepted configuration snapshot. The values are
// deliberately constants rather than settings: an unbounded log read is not expressible.
const (
	// DefaultLogLines is the line count used when a request omits it.
	DefaultLogLines = 200
	// MaxLogLines is the hard line ceiling for one query or stream.
	MaxLogLines = 1000
	// MinLogBytes is the smallest accepted byte cap.
	MinLogBytes = 1024
	// MaxLogBytes is the hard byte ceiling for one query or stream.
	MaxLogBytes = 256 << 10
	// DefaultLogWindow is the look-back used when a query omits since.
	DefaultLogWindow = 15 * time.Minute
	// MaxLogWindow is the longest accepted since/until span.
	MaxLogWindow = time.Hour
	// MaxLogLineBytes is the longest line the Control Plane keeps. A longer line is marked
	// truncated and only its prefix is returned.
	MaxLogLineBytes = 8 << 10
	// MaxLogStreamDuration bounds one live stream regardless of activity.
	MaxLogStreamDuration = 45 * time.Second
	// LogRequestLease is how long an Agent may hold a request without contacting the Control
	// Plane. A quiet live stream renews it with an empty chunk.
	LogRequestLease = 30 * time.Second
	// MaxLogStreamsPerPrincipal bounds concurrent live streams for one account.
	MaxLogStreamsPerPrincipal = 2
	// MaxLogQueriesPerPrincipal bounds concurrent non-follow queries for one account.
	MaxLogQueriesPerPrincipal = 4
	// MaxLogRequests bounds the in-memory request registry.
	MaxLogRequests = 128
	// MaxLogRequestsPerAgent bounds the work one Agent can be given at once.
	MaxLogRequestsPerAgent = 4
)

// IsKnownLogSourceKind reports whether a value is one of the declared source kinds.
func IsKnownLogSourceKind(kind contract.LogSourceKind) bool {
	switch kind {
	case contract.LogSourceKindDocker, contract.LogSourceKindJournal, contract.LogSourceKindFile:
		return true
	default:
		return false
	}
}

// Errors returned by the domain validation. Application services map them onto stable API
// codes; the messages are English operator text and never contain log content.
var (
	// ErrLogQueryInvalid reports a query outside the documented bounds.
	ErrLogQueryInvalid = errors.New("log query is invalid")
	// ErrLogSourceInvalid reports an unregistered or unsafe source target.
	ErrLogSourceInvalid = errors.New("log source is invalid")
)

// LogQuery is one bounded read request.
//
// Follow is accepted only by the stream surface. The Agent treats it as "keep reading after
// the current end until the request deadline"; a non-follow query stops at the bounded tail.
type LogQuery struct {
	NodeID   NodeID
	Source   contract.LogSourceKind
	Target   string
	SourceID string
	Lines    int
	Since    *Timestamp
	Until    *Timestamp
	Follow   bool
	MaxBytes int
}

// NormalizedLogQuery is the validated query with defaults and the resolved time window.
type NormalizedLogQuery struct {
	LogQuery
	// EffectiveSince and EffectiveUntil are never zero: the service resolves the omitted
	// bounds before handing the request to the Agent.
	EffectiveSince Timestamp
	EffectiveUntil Timestamp
}

// Normalize applies the documented defaults and validates every bound.
//
// now is the server's UTC instant. The caller must not pass a wall-clock value it read from
// the request: the window is anchored on the server so a skewed client cannot ask for an
// unbounded range.
func (q LogQuery) Normalize(now Timestamp) (NormalizedLogQuery, error) {
	now = now.UTC()
	source := contract.LogSourceKind(q.Source)
	if !IsKnownLogSourceKind(source) {
		return NormalizedLogQuery{}, fmt.Errorf("%w: the source kind is not declared", ErrLogQueryInvalid)
	}
	lines := q.Lines
	if lines == 0 {
		lines = DefaultLogLines
	}
	if lines < 1 || lines > MaxLogLines {
		return NormalizedLogQuery{}, fmt.Errorf("%w: lines must be between 1 and %d", ErrLogQueryInvalid, MaxLogLines)
	}
	maxBytes := q.MaxBytes
	if maxBytes == 0 {
		maxBytes = MaxLogBytes
	}
	if maxBytes < MinLogBytes || maxBytes > MaxLogBytes {
		return NormalizedLogQuery{}, fmt.Errorf("%w: max_bytes must be between %d and %d", ErrLogQueryInvalid, MinLogBytes, MaxLogBytes)
	}

	target := strings.TrimSpace(q.Target)
	sourceID := strings.TrimSpace(q.SourceID)
	switch source {
	case contract.LogSourceKindFile:
		if sourceID == "" {
			return NormalizedLogQuery{}, fmt.Errorf("%w: a registered source_id is required for a file source", ErrLogQueryInvalid)
		}
		// The registered path is resolved by the service. A client-supplied target is
		// rejected rather than ignored, so an absolute path cannot ride along unnoticed.
		if target != "" {
			return NormalizedLogQuery{}, fmt.Errorf("%w: a file source is addressed by source_id, not by target", ErrLogQueryInvalid)
		}
	case contract.LogSourceKindDocker, contract.LogSourceKindJournal:
		if sourceID != "" {
			return NormalizedLogQuery{}, fmt.Errorf("%w: source_id is only valid for a file source", ErrLogQueryInvalid)
		}
		if target == "" {
			return NormalizedLogQuery{}, fmt.Errorf("%w: a target is required", ErrLogQueryInvalid)
		}
		if err := ValidateLogTarget(source, target); err != nil {
			return NormalizedLogQuery{}, err
		}
	default:
		return NormalizedLogQuery{}, fmt.Errorf("%w: the source kind is not declared", ErrLogQueryInvalid)
	}

	until := now
	if q.Until != nil && !q.Until.IsZero() {
		until = q.Until.UTC()
	}
	lookBack := DefaultLogWindow
	if q.Follow {
		// A live stream with no explicit start begins now. Replaying the query window
		// would duplicate content the caller already saw and spend the line budget on old
		// lines before the first new one arrives.
		lookBack = 0
	}
	since := until.Add(-lookBack)
	if q.Since != nil && !q.Since.IsZero() {
		since = q.Since.UTC()
	}
	if since.After(until) {
		return NormalizedLogQuery{}, fmt.Errorf("%w: since must not be after until", ErrLogQueryInvalid)
	}
	if until.After(now.Add(time.Minute)) {
		return NormalizedLogQuery{}, fmt.Errorf("%w: until is in the future", ErrLogQueryInvalid)
	}
	if until.Sub(since) > MaxLogWindow {
		return NormalizedLogQuery{}, fmt.Errorf("%w: the time window exceeds %s", ErrLogQueryInvalid, MaxLogWindow)
	}
	// A future bound is a client mistake, but a small clock skew is normal. Refuse a window
	// that starts more than one minute in the future instead of reading nothing silently.
	if since.After(now.Add(time.Minute)) {
		return NormalizedLogQuery{}, fmt.Errorf("%w: the time window starts in the future", ErrLogQueryInvalid)
	}

	return NormalizedLogQuery{
		LogQuery: LogQuery{
			NodeID:   q.NodeID,
			Source:   source,
			Target:   target,
			SourceID: sourceID,
			Lines:    lines,
			Since:    q.Since,
			Until:    q.Until,
			Follow:   q.Follow,
			MaxBytes: maxBytes,
		},
		EffectiveSince: since,
		EffectiveUntil: until,
	}, nil
}

// LogLine is one redacted line.
type LogLine struct {
	Timestamp Timestamp
	Stream    contract.LogStreamName
	Message   string
	Truncated bool
}

// LogResult is one completed query result.
type LogResult struct {
	NodeID    NodeID
	Source    contract.LogSourceKind
	Target    string
	Lines     []LogLine
	Truncated bool
	Bytes     int
	StartedAt Timestamp
	EndedAt   Timestamp
}

// LogRequest is one leased read request delivered to the owning Agent.
type LogRequest struct {
	ID       string
	AgentID  string
	NodeID   NodeID
	Source   contract.LogSourceKind
	Target   string
	Lines    int
	Since    Timestamp
	Until    Timestamp
	Follow   bool
	MaxBytes int
	Deadline Timestamp
}

// LogSource is one registered file source.
//
// Only file sources are registered. A Docker container and ajournal unit are observed
// identifiers, so registering them would duplicate inventory and go stale on the next
// rename. A file has no inventory identity, which is exactly why it needs an explicit,
// auditable registration.
type LogSource struct {
	ID          string
	NodeID      NodeID
	Kind        contract.LogSourceKind
	Target      string
	DisplayName string
	CreatedBy   string
	CreatedAt   Timestamp
}

// ValidateLogTarget validates a target for a source kind.
//
// The rules are intentionally narrow: a Docker target is an identifier, a journal target is
// a unit name, and a file target is a relative path with no traversal segment. The checks
// here stop a shape that can never be legitimate; the Agent still proves the container is
// visible, the unit is in its registered scope and the file is inside its log root.
func ValidateLogTarget(kind contract.LogSourceKind, target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return fmt.Errorf("%w: a target is required", ErrLogSourceInvalid)
	}
	if len(target) > 512 {
		return fmt.Errorf("%w: the target exceeds 512 characters", ErrLogSourceInvalid)
	}
	for _, char := range target {
		if char == 0 || char == '\n' || char == '\r' || char == '\t' {
			return fmt.Errorf("%w: the target contains a control character", ErrLogSourceInvalid)
		}
	}
	switch kind {
	case contract.LogSourceKindDocker:
		if len(target) > 256 {
			return fmt.Errorf("%w: a container target exceeds 256 characters", ErrLogSourceInvalid)
		}
		for _, char := range target {
			switch {
			case char >= 'a' && char <= 'z':
			case char >= 'A' && char <= 'Z':
			case char >= '0' && char <= '9':
			case char == '_' || char == '.' || char == '-':
			default:
				return fmt.Errorf("%w: a container target is not an identifier", ErrLogSourceInvalid)
			}
		}
		return nil
	case contract.LogSourceKindJournal:
		if len(target) > 256 {
			return fmt.Errorf("%w: a journal target exceeds 256 characters", ErrLogSourceInvalid)
		}
		for _, char := range target {
			switch {
			case char >= 'a' && char <= 'z':
			case char >= 'A' && char <= 'Z':
			case char >= '0' && char <= '9':
			case char == '_' || char == '.' || char == '-' || char == '@' || char == ':' || char == '\\':
			default:
				return fmt.Errorf("%w: a journal target is not a unit name", ErrLogSourceInvalid)
			}
		}
		return nil
	case contract.LogSourceKindFile:
		return validateLogFilePath(target)
	default:
		return fmt.Errorf("%w: the source kind is not declared", ErrLogSourceInvalid)
	}
}

// validateLogFilePath accepts a clean, relative, traversal-free path.
//
// It does not touch the filesystem: the Agent performs the symlink and regular-file checks
// against its configured root at read time. The shape check is still mandatory, because a
// registration is the allowlist and must not itself contain `..` or an absolute path.
func validateLogFilePath(target string) error {
	if strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
		return fmt.Errorf("%w: a log file path must be relative", ErrLogSourceInvalid)
	}
	if strings.Contains(target, `\`) {
		return fmt.Errorf("%w: a log file path must use forward slashes", ErrLogSourceInvalid)
	}
	if len(target) > 512 {
		return fmt.Errorf("%w: a log file path exceeds 512 characters", ErrLogSourceInvalid)
	}
	cleaned := path.Clean(target)
	if cleaned != target {
		return fmt.Errorf("%w: a log file path must be clean", ErrLogSourceInvalid)
	}
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("%w: a log file path must not traverse", ErrLogSourceInvalid)
	}
	for _, segment := range strings.Split(cleaned, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("%w: a log file path must not contain an empty or traversal segment", ErrLogSourceInvalid)
		}
	}
	return nil
}
