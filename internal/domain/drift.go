package domain

// DriftState is the lifecycle of one configuration-drift record.
//
// It is separate from the event severity: a drift record says whether the configuration is still
// different from its baseline, while the event says how loudly the change was announced.
type DriftState string

// Declared drift states. They are stable machine values, never localized.
const (
	// DriftStateActive means the configuration is still different from the confirmed baseline.
	DriftStateActive DriftState = "active"
	// DriftStateCleared means the configuration returned to the baseline or an expected change
	// replaced it.
	DriftStateCleared DriftState = "cleared"
)

// IsKnownDriftState reports whether the value is a declared state.
func IsKnownDriftState(state DriftState) bool {
	return state == DriftStateActive || state == DriftStateCleared
}

// DriftRecord is the current projected state of one fingerprinted resource.
//
// History stays in the events table; this record is the read-optimised current state, keyed by
// (node, kind, resource key). Payload is the redacted structured diff exactly as it arrived, so a
// read-back can explain the change without re-deriving it.
type DriftRecord struct {
	NodeID         NodeID
	Kind           string
	ResourceKey    string
	ResourceID     *ResourceID
	DisplayName    string
	State          DriftState
	ChangeType     string
	Classification string
	Severity       Severity
	// FingerprintVersion is the algorithm version that produced the diff.
	FingerprintVersion string
	DiffDigest         string
	FieldCount         int
	OccurrenceCount    int
	FirstDetectedAt    Timestamp
	LastDetectedAt     Timestamp
	ClearedAt          *Timestamp
	Payload            map[string]any
}

// DriftSummary is one aggregation bucket.
//
// The query groups by (kind, state, classification), which answers "how much unplanned drift is
// active" without returning every record. A summary is never used for authorization; the storage
// query applies the caller's scope before grouping.
type DriftSummary struct {
	Kind           string
	State          DriftState
	Classification string
	Count          int
}
