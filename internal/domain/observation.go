package domain

import "time"

// Read-only Unknown observation protocol (Issue #162 W04b).
//
// The Control Plane may ask the Agent that held an Unknown attempt for a bounded structured
// observation of the exact task targets. The request is a separate read-only message: it never
// reuses the task write executor, never carries arbitrary commands or paths, and can only select
// a registered validator. Observations never resolve a task; a human decision remains required.

// Observation validator names. They are stable machine values; only registered read-only
// validators are accepted.
const (
	ObservationValidatorSystemdUnit     = "systemd_unit_state"
	ObservationValidatorDockerContainer = "docker_container_state"
)

// Observation request lifecycle states stored in unknown_observations.
const (
	ObservationStatusPending    = "pending"
	ObservationStatusDispatched = "dispatched"
	ObservationStatusCompleted  = "completed"
	ObservationStatusFailed     = "failed"
	ObservationStatusExpired    = "expired"
)

// Observation terminal result statuses.
const (
	ObservationResultObserved    = "observed"
	ObservationResultUnavailable = "unavailable"
	ObservationResultFailed      = "failed"
)

// Observation bounds and timing. Remote observation requests use a separate persisted budget
// from the local snapshot re-read checks and a backoff after any terminal request.
const (
	MaxRemoteUnknownObservations = 2
	MaxObservationTargets        = 10
	MaxObservationFindings       = 10
	MaxObservationStateFields    = 16
	ObservationValidityWindow    = 5 * time.Minute
	ObservationRetryBackoff      = 2 * time.Minute
)

// KnownObservationValidator reports whether the validator name is registered.
func KnownObservationValidator(validator string) bool {
	return validator == ObservationValidatorSystemdUnit || validator == ObservationValidatorDockerContainer
}

// ObservationFinding is one bounded read-only field result keyed by exact target resource id.
type ObservationFinding struct {
	TargetResourceID ResourceID
	Kind             string
	Found            bool
	State            map[string]string
	ObservedAt       Timestamp
}

// UnknownObservation is one persisted read-only observation request and its terminal result.
type UnknownObservation struct {
	ID                string
	TaskID            TaskID
	Attempt           int
	NodeID            NodeID
	AgentID           AgentIdentityID
	PlanFingerprint   string
	Operation         string
	Validator         string
	TargetResourceIDs []ResourceID
	Status            string
	RequestedAt       Timestamp
	ValidUntil        Timestamp
	DispatchedAt      *Timestamp
	CompletedAt       *Timestamp
	ResultStatus      string
	Findings          []ObservationFinding
	ObservedAt        *Timestamp
	ErrorCode         string
	ResultDigest      string
	CreatedAt         Timestamp
	UpdatedAt         Timestamp
}
