// Package watchtower owns the structured payloads the Agent reports for Issue #23.
//
// The package is shared by the Agent and the Control Plane so both sides validate the same
// document. It deliberately contains no host access and no Docker type: the Agent's observer
// reads the host, this package only says what a report looks like and what a valid value is.
//
// # The boundary
//
// Watchtower stays responsible for its own image-update workflow. FleetOps observes it and
// correlates an update with the container's before/after image digest; nothing in this package
// can pull an image, recreate a container, change a Watchtower label or call the Watchtower API.
//
// # Why the payload is versioned
//
// The event type says "this is a Watchtower observation"; the payload version says which fields
// that observation carries. A newer Agent can therefore add a field without making an older
// Control Plane guess, and an unsupported version is rejected rather than partially decoded.
package watchtower

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PayloadVersion is the only payload version this build produces and accepts.
const PayloadVersion = 1

// EventSource is the stable source value the Agent stamps on every Watchtower event.
const EventSource = "watchtower"

// Observation states. They are the contract's CollectorAvailability vocabulary, repeated here
// because this package must not import the generated contract only to compare a state string.
const (
	StateAvailable          = "available"
	StateNotInstalled       = "not_installed"
	StatePermissionDenied   = "permission_denied"
	StateRestricted         = "restricted"
	StateUnsupportedVersion = "unsupported_version"
	StateQueryFailed        = "query_failed"
)

// Stable machine details. They are persisted and read by an operator; they are never localized
// and never contain log text from the observed container.
const (
	DetailWatchtowerFound       = "watchtower_found"
	DetailWatchtowerAbsent      = "watchtower_absent"
	DetailDockerUnavailable     = "docker_unavailable"
	DetailLogUnreadable         = "log_unreadable"
	DetailLogFormatUnknown      = "log_format_unknown"
	DetailLogFormatChanged      = "log_format_changed"
	DetailLogVersionUnknown     = "log_version_unknown"
	DetailLogVersionUnsupported = "log_version_unsupported"
)

// Update outcomes and reasons. An outcome is a fact about the update the log reported; a
// reason is the stable explanation for a failure.
const (
	OutcomeSucceeded = "succeeded"
	OutcomeFailed    = "failed"

	ReasonUnhealthyAfterUpdate = "unhealthy_after_update"
	ReasonHealthyAfterUpdate   = "healthy_after_update"
	ReasonContainerNotRunning  = "container_not_running"
	ReasonUpdateFailed         = "update_failed"
	ReasonSessionRecovered     = "session_recovered"
)

// Alert states carried by an alert payload.
const (
	AlertActive  = "active"
	AlertCleared = "cleared"
)

// Alert reasons.
const (
	ReasonInactive = "no_recent_activity"
	ReasonExited   = "exit"
	ReasonResumed  = "resumed"
	ReasonStarted  = "started"
)

// Log format families the parser recognises.
const (
	LogFormatLogrusText = "logrus_text_v1"
	LogFormatJSON       = "json_v1"
	LogFormatUnknown    = "unknown"
)

// Bounds shared by validation and by the Agent before it builds a payload.
const (
	MaxInstances      = 32
	MaxScans          = 64
	maxIDLength       = 128
	maxNameLength     = 256
	maxImageLength    = 512
	maxVersionLength  = 64
	maxDetailLength   = 64
	maxDigestLength   = 256
	maxResourceLength = 128
	maxUpdateIDLength = 64
)

// Instance is one Watchtower container as observed. It is reported data: a value here never
// grants a capability and never changes a container.
type Instance struct {
	ContainerID       string       `json:"container_id"`
	Name              string       `json:"name,omitempty"`
	Image             string       `json:"image,omitempty"`
	Version           string       `json:"version,omitempty"`
	VersionKnown      bool         `json:"version_known"`
	Status            string       `json:"status,omitempty"`
	Health            string       `json:"health,omitempty"`
	ComposeProject    string       `json:"compose_project,omitempty"`
	ComposeService    string       `json:"compose_service,omitempty"`
	LogFormat         string       `json:"log_format,omitempty"`
	LastActivityAt    *time.Time   `json:"last_activity_at,omitempty"`
	LastScanAt        *time.Time   `json:"last_scan_at,omitempty"`
	FirstSeenAt       *time.Time   `json:"first_seen_at,omitempty"`
	ScansInWindow     int          `json:"scans_in_window,omitempty"`
	UpdatesInWindow   int          `json:"updates_in_window,omitempty"`
	FailuresInWindow  int          `json:"failures_in_window,omitempty"`
	LatestScanSummary *ScanSummary `json:"latest_scan,omitempty"`
}

// ScanSummary is one completed Watchtower session parsed from its log.
//
// The counts are the totals Watchtower itself printed. They are evidence of what the instance
// said, not a count FleetOps recomputed.
type ScanSummary struct {
	At      time.Time `json:"at"`
	Scanned int       `json:"scanned"`
	Updated int       `json:"updated"`
	Failed  int       `json:"failed"`
	Skipped int       `json:"skipped"`
}

// ObservationPayload is the periodic read-only observation of every Watchtower instance on one
// node. It is projected into the current instance inventory; the individual update events are
// separate because each one is a distinct correlation on the resource graph.
type ObservationPayload struct {
	Version     int           `json:"version"`
	State       string        `json:"state"`
	Detail      string        `json:"detail,omitempty"`
	CollectedAt time.Time     `json:"collected_at"`
	Instances   []Instance    `json:"instances"`
	Scans       []ScanSummary `json:"scans,omitempty"`
}

// UpdatePayload is one container update Watchtower reported.
//
// PreviousDigest and ImageDigest are the before/after evidence. Either may be empty when the
// Agent had no earlier observation or could not read the current container; empty means unknown
// and is never rendered as "no change".
type UpdatePayload struct {
	Version                     int       `json:"version"`
	UpdateID                    string    `json:"update_id"`
	WatchtowerContainerID       string    `json:"watchtower_container_id,omitempty"`
	WatchtowerName              string    `json:"watchtower_name,omitempty"`
	WatchtowerVersion           string    `json:"watchtower_version,omitempty"`
	ContainerKey                string    `json:"container_key,omitempty"`
	ContainerResourceID         string    `json:"container_resource_id,omitempty"`
	PreviousContainerResourceID string    `json:"previous_container_resource_id,omitempty"`
	ContainerName               string    `json:"container_name,omitempty"`
	ComposeProject              string    `json:"compose_project,omitempty"`
	ComposeService              string    `json:"compose_service,omitempty"`
	Image                       string    `json:"image,omitempty"`
	PreviousDigest              string    `json:"previous_digest,omitempty"`
	ImageDigest                 string    `json:"image_digest,omitempty"`
	Outcome                     string    `json:"outcome"`
	Reason                      string    `json:"reason,omitempty"`
	ScanAt                      time.Time `json:"scan_at"`
	ObservedAt                  time.Time `json:"observed_at"`
}

// AlertPayload is one lifecycle alert about an instance: inactivity, an exit, or the recovery
// from either. It carries no container update and no log text.
type AlertPayload struct {
	Version               int        `json:"version"`
	State                 string     `json:"state"`
	Reason                string     `json:"reason"`
	Detail                string     `json:"detail,omitempty"`
	WatchtowerContainerID string     `json:"watchtower_container_id,omitempty"`
	WatchtowerName        string     `json:"watchtower_name,omitempty"`
	ResourceID            string     `json:"resource_id,omitempty"`
	LastActivityAt        *time.Time `json:"last_activity_at,omitempty"`
	ObservedAt            time.Time  `json:"observed_at"`
}

// Validate checks an observation payload before it reaches the wire or storage.
func (p ObservationPayload) Validate() error {
	if p.Version != PayloadVersion {
		return fmt.Errorf("unsupported watchtower observation version %d", p.Version)
	}
	if !KnownState(p.State) {
		return fmt.Errorf("undeclared watchtower state %q", p.State)
	}
	if err := validateDetail(p.Detail); err != nil {
		return err
	}
	if p.CollectedAt.IsZero() {
		return errors.New("watchtower observation requires collected_at")
	}
	if len(p.Instances) > MaxInstances {
		return fmt.Errorf("watchtower observation has %d instances, limit is %d",
			len(p.Instances), MaxInstances)
	}
	seen := make(map[string]struct{}, len(p.Instances))
	for index, instance := range p.Instances {
		if err := instance.validate(); err != nil {
			return fmt.Errorf("instance %d: %w", index, err)
		}
		if _, duplicate := seen[instance.ContainerID]; duplicate {
			return fmt.Errorf("instance %d: duplicate container id %q", index, instance.ContainerID)
		}
		seen[instance.ContainerID] = struct{}{}
	}
	if len(p.Scans) > MaxScans {
		return fmt.Errorf("watchtower observation has %d scans, limit is %d", len(p.Scans), MaxScans)
	}
	for index, scan := range p.Scans {
		if err := scan.validate(); err != nil {
			return fmt.Errorf("scan %d: %w", index, err)
		}
	}
	return nil
}

// Validate checks one instance.
func (i Instance) validate() error {
	if strings.TrimSpace(i.ContainerID) == "" || len(i.ContainerID) > maxIDLength {
		return fmt.Errorf("container id must be 1..%d characters", maxIDLength)
	}
	if err := validateBounded("name", i.Name, maxNameLength); err != nil {
		return err
	}
	if err := validateBounded("image", i.Image, maxImageLength); err != nil {
		return err
	}
	if err := validateBounded("version", i.Version, maxVersionLength); err != nil {
		return err
	}
	if err := validateBounded("status", i.Status, 64); err != nil {
		return err
	}
	if err := validateBounded("health", i.Health, 64); err != nil {
		return err
	}
	if err := validateBounded("compose_project", i.ComposeProject, 128); err != nil {
		return err
	}
	if err := validateBounded("compose_service", i.ComposeService, 128); err != nil {
		return err
	}
	if err := validateBounded("log_format", i.LogFormat, 32); err != nil {
		return err
	}
	return nil
}

// Validate checks one scan summary.
func (s ScanSummary) validate() error {
	if s.At.IsZero() {
		return errors.New("scan instant is required")
	}
	if s.Scanned < 0 || s.Updated < 0 || s.Failed < 0 || s.Skipped < 0 {
		return errors.New("scan counts cannot be negative")
	}
	return nil
}

// Validate checks an update payload.
func (p UpdatePayload) Validate() error {
	if p.Version != PayloadVersion {
		return fmt.Errorf("unsupported watchtower update version %d", p.Version)
	}
	if strings.TrimSpace(p.UpdateID) == "" || len(p.UpdateID) > maxUpdateIDLength {
		return fmt.Errorf("update id must be 1..%d characters", maxUpdateIDLength)
	}
	switch p.Outcome {
	case OutcomeSucceeded, OutcomeFailed:
	default:
		return fmt.Errorf("undeclared watchtower update outcome %q", p.Outcome)
	}
	if err := validateDetail(p.Reason); err != nil {
		return err
	}
	if p.Outcome == OutcomeFailed && p.Reason == "" {
		return errors.New("a failed watchtower update requires a reason")
	}
	if p.ScanAt.IsZero() || p.ObservedAt.IsZero() {
		return errors.New("watchtower update requires scan_at and observed_at")
	}
	for name, value := range map[string]string{
		"watchtower_container_id":        p.WatchtowerContainerID,
		"watchtower_name":                p.WatchtowerName,
		"container_key":                  p.ContainerKey,
		"container_resource_id":          p.ContainerResourceID,
		"previous_container_resource_id": p.PreviousContainerResourceID,
		"container_name":                 p.ContainerName,
		"compose_project":                p.ComposeProject,
		"compose_service":                p.ComposeService,
		"image":                          p.Image,
		"previous_digest":                p.PreviousDigest,
		"image_digest":                   p.ImageDigest,
	} {
		limit := maxNameLength
		switch name {
		case "watchtower_container_id", "container_resource_id", "previous_container_resource_id":
			limit = maxResourceLength
		case "container_key":
			limit = 512
		case "image":
			limit = maxImageLength
		case "previous_digest", "image_digest":
			limit = maxDigestLength
		case "compose_project", "compose_service":
			limit = 128
		}
		if err := validateBounded(name, value, limit); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks an alert payload.
func (p AlertPayload) Validate() error {
	if p.Version != PayloadVersion {
		return fmt.Errorf("unsupported watchtower alert version %d", p.Version)
	}
	switch p.State {
	case AlertActive, AlertCleared:
	default:
		return fmt.Errorf("undeclared watchtower alert state %q", p.State)
	}
	if strings.TrimSpace(p.Reason) == "" || len(p.Reason) > maxDetailLength {
		return fmt.Errorf("alert reason must be 1..%d characters", maxDetailLength)
	}
	if err := validateDetail(p.Detail); err != nil {
		return err
	}
	if p.ObservedAt.IsZero() {
		return errors.New("watchtower alert requires observed_at")
	}
	if err := validateBounded("watchtower_container_id", p.WatchtowerContainerID, maxResourceLength); err != nil {
		return err
	}
	if err := validateBounded("watchtower_name", p.WatchtowerName, maxNameLength); err != nil {
		return err
	}
	if err := validateBounded("resource_id", p.ResourceID, maxResourceLength); err != nil {
		return err
	}
	return nil
}

// KnownState reports whether value is one of the six declared availability states.
func KnownState(value string) bool {
	switch value {
	case StateAvailable, StateNotInstalled, StatePermissionDenied, StateRestricted,
		StateUnsupportedVersion, StateQueryFailed:
		return true
	default:
		return false
	}
}

// KnownLogFormat reports whether value is a recognised log family.
func KnownLogFormat(value string) bool {
	switch value {
	case LogFormatLogrusText, LogFormatJSON, LogFormatUnknown:
		return true
	default:
		return false
	}
}

// ParseObservation decodes and validates one observation payload.
func ParseObservation(raw map[string]any) (ObservationPayload, error) {
	var payload ObservationPayload
	if err := decode(raw, &payload, "watchtower observation"); err != nil {
		return ObservationPayload{}, err
	}
	return payload, nil
}

// ParseUpdate decodes and validates one update payload.
func ParseUpdate(raw map[string]any) (UpdatePayload, error) {
	var payload UpdatePayload
	if err := decode(raw, &payload, "watchtower update"); err != nil {
		return UpdatePayload{}, err
	}
	return payload, nil
}

// ParseAlert decodes and validates one alert payload.
func ParseAlert(raw map[string]any) (AlertPayload, error) {
	var payload AlertPayload
	if err := decode(raw, &payload, "watchtower alert"); err != nil {
		return AlertPayload{}, err
	}
	return payload, nil
}

// MarshalObservation encodes one observation payload as the event payload map.
func MarshalObservation(payload ObservationPayload) (map[string]any, error) {
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	return encode(payload, "watchtower observation")
}

// MarshalUpdate encodes one update payload as the event payload map.
func MarshalUpdate(payload UpdatePayload) (map[string]any, error) {
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	return encode(payload, "watchtower update")
}

// MarshalAlert encodes one alert payload as the event payload map.
func MarshalAlert(payload AlertPayload) (map[string]any, error) {
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	return encode(payload, "watchtower alert")
}

// IsUpdateEvent reports whether an event type carries an UpdatePayload.
func IsUpdateEvent(eventType string) bool {
	switch eventType {
	case "watchtower.update_detected", "watchtower.update_failed", "watchtower.update_recovered":
		return true
	default:
		return false
	}
}

// IsAlertEvent reports whether an event type carries an AlertPayload.
func IsAlertEvent(eventType string) bool {
	switch eventType {
	case "watchtower.inactive", "watchtower.activity_resumed",
		"watchtower.instance_exited", "watchtower.instance_recovered":
		return true
	default:
		return false
	}
}

func decode(raw map[string]any, target any, subject string) error {
	if len(raw) == 0 {
		return fmt.Errorf("%s payload is empty", subject)
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("encode %s payload: %w", subject, err)
	}
	if err := json.Unmarshal(encoded, target); err != nil {
		return fmt.Errorf("decode %s payload: %w", subject, err)
	}
	validated, ok := target.(interface{ Validate() error })
	if !ok {
		return fmt.Errorf("%s payload has no validator", subject)
	}
	if err := validated.Validate(); err != nil {
		return err
	}
	return nil
}

func encode(payload any, subject string) (map[string]any, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode %s payload: %w", subject, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		return nil, fmt.Errorf("decode %s payload map: %w", subject, err)
	}
	return raw, nil
}

func validateBounded(name, value string, limit int) error {
	if len(value) > limit {
		return fmt.Errorf("%s exceeds %d characters", name, limit)
	}
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%s contains a NUL byte", name)
	}
	return nil
}

func validateDetail(detail string) error {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > maxDetailLength {
		return fmt.Errorf("detail exceeds %d characters", maxDetailLength)
	}
	for _, char := range trimmed {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= '0' && char <= '9':
		case char == '_' || char == '-' || char == '.':
		default:
			return fmt.Errorf("detail %q is not a stable machine value", trimmed)
		}
	}
	return nil
}
