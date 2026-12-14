package domain

// Watchtower observation and update correlation (Issue #23).
//
// The domain types are the Control Plane's read model. They deliberately contain no log text
// and no command: a Watchtower update is identified by the container's resource id, the
// Watchtower container that reported it and the before/after image digest.

// AuditActionWatchtowerUpdate is the #33 action recorded for one correlated update.
const AuditActionWatchtowerUpdate = "watchtower.update.recorded"

// Watchtower update outcomes. They are stable machine values.
const (
	WatchtowerOutcomeSucceeded = "succeeded"
	WatchtowerOutcomeFailed    = "failed"
)

// WatchtowerInstance is one observed Watchtower container.
type WatchtowerInstance struct {
	NodeID         NodeID
	ContainerID    string
	Name           string
	Image          string
	Version        string
	VersionKnown   bool
	Status         string
	Health         string
	ComposeProject string
	ComposeService string
	LogFormat      string
	State          string
	Detail         string
	LastActivityAt *Timestamp
	LastScanAt     *Timestamp
	ObservedAt     Timestamp
	ReceivedAt     Timestamp
}

// WatchtowerStatus is one node's current Watchtower availability.
//
// A node with no status has not reported yet. That is different from `not_installed`, which is
// a completed observation that found no Watchtower.
type WatchtowerStatus struct {
	NodeID        NodeID
	State         string
	Detail        string
	ObservedAt    Timestamp
	ReceivedAt    Timestamp
	InstanceCount int
}

// WatchtowerUpdate is one correlated container update.
//
// PreviousDigest and ImageDigest are the evidence of the image change. Either can be empty when
// the node had no earlier observation or could not read the current container; empty means
// unknown, never "unchanged".
type WatchtowerUpdate struct {
	NodeID                      NodeID
	UpdateID                    string
	WatchtowerContainerID       string
	WatchtowerName              string
	ContainerKey                string
	ContainerResourceID         string
	PreviousContainerResourceID string
	ContainerName               string
	ComposeProject              string
	ComposeService              string
	Image                       string
	PreviousDigest              string
	ImageDigest                 string
	Outcome                     string
	Reason                      string
	ScanAt                      Timestamp
	ObservedAt                  Timestamp
	ReceivedAt                  Timestamp
	EventID                     EventID
	AuditSequence               int64
}

// WatchtowerUpdateFilter is the declared update list filter.
//
// It has no free-form query language: each field is a closed set or an exact identifier, so a
// filter cannot become an injection surface.
type WatchtowerUpdateFilter struct {
	NodeID              *NodeID
	Outcome             string
	ContainerResourceID string
}
