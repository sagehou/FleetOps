package watchtower

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

// Defaults bound one observation.
const (
	// DefaultInactivityThreshold is how long an instance may produce no log line and no
	// completed scan before it is reported inactive. Watchtower's default interval is 24 hours;
	// 36 hours allows one missed cycle without turning a normal schedule into an alert.
	DefaultInactivityThreshold = 36 * time.Hour
	// DefaultMaxLogLines is the bounded tail read per instance and cycle.
	DefaultMaxLogLines = 500
	// DefaultMaxLogBytes bounds the bytes read per instance and cycle.
	DefaultMaxLogBytes = 256 << 10
	// maxLogLinesHardCap protects the parser from a caller that asks for an unbounded read.
	maxLogLinesHardCap = 2000
)

// DockerSource is the read-only Docker surface the observer consumes.
//
// It is narrower than adapters.DockerRuntime on purpose: the observer needs the container list
// and the capability, and a fake can provide both without implementing a lifecycle method.
type DockerSource interface {
	Capability(ctx context.Context) adapters.DockerCapability
	ListContainers(ctx context.Context) ([]adapters.ContainerState, error)
}

// LogSource is the bounded log reader from Issue #19. The observer never writes a log, executes
// a command or touches the Engine API directly.
type LogSource interface {
	Read(ctx context.Context, request adapters.LogReadRequest, emit func(adapters.LogReadLine) error) error
}

// Config configures the observer.
type Config struct {
	// Docker is the read-only container source. Required.
	Docker DockerSource
	// Logs is the bounded log source. Required.
	Logs LogSource
	// Now supplies the collection instant. A nil function uses the system clock.
	Now func() time.Time
	// InactivityThreshold overrides DefaultInactivityThreshold. A negative value disables the
	// inactivity alert and is reserved for tests.
	InactivityThreshold time.Duration
	// MaxLogLines and MaxLogBytes bound one instance read. Zero uses the defaults.
	MaxLogLines int
	MaxLogBytes int
}

// Observer performs one read-only Watchtower observation.
type Observer struct {
	docker     DockerSource
	logs       LogSource
	now        func() time.Time
	inactivity time.Duration
	maxLines   int
	maxBytes   int
}

// New validates the configuration.
func New(config Config) (*Observer, error) {
	if config.Docker == nil {
		return nil, errors.New("watchtower: Docker source is required")
	}
	if config.Logs == nil {
		return nil, errors.New("watchtower: log source is required")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	inactivity := config.InactivityThreshold
	if inactivity == 0 {
		inactivity = DefaultInactivityThreshold
	}
	maxLines := config.MaxLogLines
	if maxLines <= 0 {
		maxLines = DefaultMaxLogLines
	}
	if maxLines > maxLogLinesHardCap {
		maxLines = maxLogLinesHardCap
	}
	maxBytes := config.MaxLogBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLogBytes
	}
	return &Observer{
		docker:     config.Docker,
		logs:       config.Logs,
		now:        now,
		inactivity: inactivity,
		maxLines:   maxLines,
		maxBytes:   maxBytes,
	}, nil
}

// InstanceState is the durable per-instance state the next observation needs.
type InstanceState struct {
	ContainerID    string    `json:"container_id"`
	Name           string    `json:"name,omitempty"`
	Running        bool      `json:"running"`
	FirstSeenAt    time.Time `json:"first_seen_at"`
	LastActivityAt time.Time `json:"last_activity_at,omitempty"`
	LastScanAt     time.Time `json:"last_scan_at,omitempty"`
	LogCursor      time.Time `json:"log_cursor,omitempty"`
	LastStatus     string    `json:"last_status,omitempty"`
	Health         string    `json:"health,omitempty"`
	Format         string    `json:"format,omitempty"`
	Version        string    `json:"version,omitempty"`
	VersionKnown   bool      `json:"version_known"`
	State          string    `json:"state,omitempty"`
	Detail         string    `json:"detail,omitempty"`
}

// ContainerImage is the last observed image identity of one watched container.
//
// The key is Compose project/service when both labels exist, otherwise the container name. A
// Watchtower rebuild changes the Docker container id, so keying by id would lose the "before"
// digest exactly when it matters. The resource ids keep the graph identity of both the old and
// the new container.
type ContainerImage struct {
	Key            string    `json:"key"`
	ContainerID    string    `json:"container_id"`
	ResourceID     string    `json:"resource_id"`
	Name           string    `json:"name,omitempty"`
	Image          string    `json:"image,omitempty"`
	Digest         string    `json:"digest,omitempty"`
	ComposeProject string    `json:"compose_project,omitempty"`
	ComposeService string    `json:"compose_service,omitempty"`
	LastUpdateKey  string    `json:"last_update_key,omitempty"`
	LastSeenAt     time.Time `json:"last_seen_at"`
}

// AlertState is one active or cleared alert episode on the node.
type AlertState struct {
	Key          string    `json:"key"`
	Active       bool      `json:"active"`
	Since        time.Time `json:"since"`
	LastEventID  string    `json:"last_event_id,omitempty"`
	LastUpdateID string    `json:"last_update_id,omitempty"`
	ResourceID   string    `json:"resource_id,omitempty"`
	Reason       string    `json:"reason,omitempty"`
}

// PriorState is everything the next observation needs from the previous one.
type PriorState struct {
	Instances          map[string]InstanceState  `json:"instances"`
	Containers         map[string]ContainerImage `json:"containers"`
	Alerts             map[string]AlertState     `json:"alerts"`
	LastObservationKey string                    `json:"last_observation_key,omitempty"`
}

// Event is one event the observation wants published.
type Event struct {
	ID         string
	Type       contract.EventType
	Severity   contract.Severity
	ResourceID domain.ResourceID
	Update     *shared.UpdatePayload
	Alert      *shared.AlertPayload
	Observed   *shared.ObservationPayload
}

// Observation is the complete result of one read-only collection.
type Observation struct {
	// State is the collector availability, in the same vocabulary Docker and systemd use.
	State      adapters.CapabilityState
	Detail     string
	ObservedAt time.Time
	Instances  []shared.Instance
	Scans      []shared.ScanSummary
	// Updates are the correlations this observation found, for tests and logs. The events
	// below are the publishable form.
	Updates []shared.UpdatePayload
	Events  []Event
	// Next is the state to persist after every event is queued. Advance is false only when the
	// Docker container list could not be read; the previous state is then kept entirely. A
	// partial log read advances the alert/status state while preserving the previous instance
	// and image baseline.
	Next    PriorState
	Advance bool
}

// Observe performs one bounded observation.
//
// A host condition (no Docker, no Watchtower, an unreadable log, an unsupported Watchtower
// version) is reported as a state and never returned as an error: an Agent loop that errors on
// every cycle would make a healthy host look broken. An error is reserved for a condition the
// caller must handle, for example a cancelled context.
func (o *Observer) Observe(ctx context.Context, nodeID domain.NodeID, prior PriorState) (Observation, error) {
	now := o.now().UTC()
	prior = normalizePrior(prior)
	capability := o.docker.Capability(ctx)
	if capability.State != adapters.CapabilityStateAvailable {
		return Observation{
			State:      capability.State,
			Detail:     shared.DetailDockerUnavailable,
			ObservedAt: now,
			Next:       prior,
			Advance:    false,
		}, nil
	}

	containers, err := o.docker.ListContainers(ctx)
	if err != nil {
		state := adapters.ClassifyCapabilityState(err)
		return Observation{
			State:      state,
			Detail:     shared.DetailDockerUnavailable,
			ObservedAt: now,
			Next:       prior,
			Advance:    false,
		}, nil
	}

	instances := Detect(containers)
	next := PriorState{
		Instances:          make(map[string]InstanceState, len(instances)),
		Containers:         currentContainerImages(nodeID, containers, instances, prior, now),
		Alerts:             make(map[string]AlertState, len(prior.Alerts)),
		LastObservationKey: prior.LastObservationKey,
	}
	for key, alert := range prior.Alerts {
		next.Alerts[key] = alert
	}

	if len(instances) == 0 {
		return o.noInstances(now, nodeID, prior, next)
	}

	observation := Observation{
		State:      adapters.CapabilityStateAvailable,
		Detail:     shared.DetailWatchtowerFound,
		ObservedAt: now,
		Next:       next,
		Advance:    true,
	}
	currentInstances := make(map[string]struct{}, len(instances))
	for _, instance := range instances {
		currentInstances[instance.ID] = struct{}{}
	}
	// An alert belongs to one instance. If that instance disappears while another remains, the
	// condition no longer applies; recover it once and remove the episode instead of leaving it
	// active forever. The noInstances path covers the case where every instance is gone.
	for key, alert := range prior.Alerts {
		if !alert.Active {
			continue
		}
		parts := strings.SplitN(key, "|", 3)
		if len(parts) < 2 {
			continue
		}
		if _, present := currentInstances[parts[1]]; present {
			continue
		}
		if event, ok := recoveryEvent(now, alert, nil); ok {
			observation.Events = append(observation.Events, event)
		}
		delete(next.Alerts, key)
	}

	watchedByName, watchedByKey := indexWatchedContainers(containers, instances)
	states := make([]InstanceState, 0, len(instances))
	var (
		anyRead   bool
		anyFailed bool
		detail    string
	)
	for _, instance := range instances {
		state, result, logErr := o.observeInstance(ctx, instance, prior, now)
		next.Instances[instance.ID] = state
		states = append(states, state)
		// The Docker list was read, so this is the complete set of Watchtower containers.
		// A failed log read still contributes the instance's current container state and its
		// last known log activity; it contributes no update evidence.
		observation.Instances = append(observation.Instances, sharedInstanceOf(instance, state, result))
		if logErr != nil {
			anyFailed = true
			detail = shared.DetailLogUnreadable
			observation.State = adapters.CapabilityStateFailed
			if classified := adapters.ClassifyCapabilityState(logErr); classified != adapters.CapabilityStateFailed {
				observation.State = classified
			}
			// The log is unreadable, but the container's own status and health are still
			// observed. An exit transition and an active update alert must not wait for a
			// readable log.
			o.recoverHealthyUpdates(nodeID, now, instance.ID, state.Version, next, watchedByKey,
				&observation)
			o.evaluateLiveness(nodeID, now, instance, state, prior, next, &observation)
			continue
		}
		anyRead = true
		if !result.Supported && observation.State == adapters.CapabilityStateAvailable {
			observation.State = unsupportedState(result.Detail)
			detail = result.Detail
			if detail == "" || detail == shared.DetailWatchtowerFound {
				detail = shared.DetailLogVersionUnsupported
			}
		}
		observation.Scans = append(observation.Scans, result.Scans...)

		instanceEvents, updatedContainers, updatedAlerts := o.correlate(
			nodeID, now, instance, state, result, prior, watchedByName)
		observation.Events = append(observation.Events, instanceEvents...)
		for key, updateKey := range updatedContainers {
			image := next.Containers[key]
			image.LastUpdateKey = updateKey
			next.Containers[key] = image
		}
		for key, alert := range updatedAlerts {
			next.Alerts[key] = alert
		}
		o.recoverHealthyUpdates(nodeID, now, instance.ID, state.Version, next, watchedByKey, &observation)
		o.evaluateLiveness(nodeID, now, instance, state, prior, next, &observation)
	}
	partial := !anyRead && anyFailed
	if partial {
		// Every log read failed. The instance and container state is preserved so a later
		// readable cycle still knows the before digest and the instance baseline; the alert
		// transitions derived from the container list are still saved, and the observation key
		// advances so an unchanged failure is reported once rather than every cycle.
		observation.Next = prior
		observation.Next.Alerts = next.Alerts
		observation.Advance = true
	}
	if detail != "" {
		observation.Detail = detail
	}
	if observation.State == adapters.CapabilityStateUnsupportedVersion &&
		(detail == shared.DetailLogFormatUnknown || detail == shared.DetailLogFormatChanged) {
		// A format change is not a version claim. It is a read that produced no trustworthy
		// events, so the operator action is "investigate the format", not "upgrade Watchtower".
		observation.State = adapters.CapabilityStateFailed
	}
	sort.Slice(observation.Instances, func(i, j int) bool {
		return observation.Instances[i].ContainerID < observation.Instances[j].ContainerID
	})
	observation.Scans = trimScans(observation.Scans)
	observation.Updates = updatesOf(observation.Events)
	if observation.Advance {
		if !partial {
			observation.Next.Instances = stateMap(states)
		}
		observation.Next.LastObservationKey = observationKey(&observation)
	}
	if observation.Next.LastObservationKey != prior.LastObservationKey {
		observation.Events = append([]Event{observationEvent(now, &observation)}, observation.Events...)
	}
	return observation, nil
}

// noInstances reports a host where Docker is readable but no Watchtower runs.
//
// "No Watchtower" is not "no updates": the state is not_installed, and any alert that was about
// an instance which no longer exists is recovered so the notification episode does not stay
// active forever.
func (o *Observer) noInstances(now time.Time, nodeID domain.NodeID,
	prior PriorState, next PriorState) (Observation, error) {
	observation := Observation{
		State:      adapters.CapabilityStateUnavailable,
		Detail:     shared.DetailWatchtowerAbsent,
		ObservedAt: now,
		Next:       next,
		Advance:    true,
		Events:     make([]Event, 0, len(prior.Alerts)),
	}
	for key, alert := range prior.Alerts {
		if !alert.Active {
			continue
		}
		event, ok := recoveryEvent(now, alert, nil)
		if ok {
			observation.Events = append(observation.Events, event)
		}
		delete(next.Alerts, key)
	}
	next.Instances = map[string]InstanceState{}
	observation.Next = next
	observation.Next.LastObservationKey = observationKey(&observation)
	if observation.Next.LastObservationKey != prior.LastObservationKey {
		observation.Events = append([]Event{observationEvent(now, &observation)}, observation.Events...)
	}
	return observation, nil
}

// observeInstance reads one instance's bounded log tail and parses it.
func (o *Observer) observeInstance(ctx context.Context, container adapters.ContainerState,
	prior PriorState, now time.Time,
) (InstanceState, ParsedLogs, error) {
	previous := prior.Instances[container.ID]
	state := InstanceState{
		ContainerID:    container.ID,
		Name:           NormalizeName(container.Name),
		Running:        isRunning(container),
		FirstSeenAt:    previous.FirstSeenAt,
		LastActivityAt: previous.LastActivityAt,
		LastScanAt:     previous.LastScanAt,
		LogCursor:      previous.LogCursor,
		LastStatus:     container.Status,
		Health:         container.Health,
		Format:         previous.Format,
		Version:        previous.Version,
		VersionKnown:   previous.VersionKnown,
	}
	if state.FirstSeenAt.IsZero() {
		state.FirstSeenAt = now
	}

	lines := make([]LogLine, 0, o.maxLines)
	readErr := o.logs.Read(ctx, adapters.LogReadRequest{
		Source:   adapters.LogSourceDocker,
		Target:   container.ID,
		Lines:    o.maxLines,
		Since:    previous.LogCursor,
		MaxBytes: o.maxBytes,
	}, func(line adapters.LogReadLine) error {
		if len(lines) >= o.maxLines {
			// Stop reading once the bounded excerpt is full. Returning an error here would
			// classify a normal bound as a read failure.
			return nil
		}
		lines = append(lines, LogLine{Timestamp: line.Timestamp.UTC(), Message: line.Message})
		return nil
	})
	if readErr != nil {
		if ctx.Err() != nil {
			return state, ParsedLogs{}, ctx.Err()
		}
		state.State = string(stateForError(readErr))
		state.Detail = shared.DetailLogUnreadable
		return state, ParsedLogs{}, readErr
	}

	hint, _ := ImageVersion(container.Image)
	result := ParseLogs(lines, hint)
	state.Format = result.Format
	state.Version = result.Version
	state.VersionKnown = result.VersionKnown
	state.LastActivityAt = laterTime(state.LastActivityAt, result.LastActivityAt)
	state.LastScanAt = laterTime(state.LastScanAt, result.LastScanAt)
	state.LogCursor = laterTime(state.LogCursor, result.LastActivityAt)
	if result.Supported {
		state.State = shared.StateAvailable
	} else {
		state.State = stateVocabulary(unsupportedState(result.Detail))
	}
	state.Detail = result.Detail
	return state, result, nil
}

// correlate turns parsed updates and failures into structured events and alert state.
//
// A digest change is never inferred from the container list alone: an operator can pull and
// restart a container by hand. Only a Watchtower log line makes the update attributed to
// Watchtower; the digest pair is then resolved from the previous observation and the current
// container.
func (o *Observer) correlate(nodeID domain.NodeID, now time.Time, container adapters.ContainerState,
	state InstanceState, result ParsedLogs, prior PriorState,
	watchedByName map[string]adapters.ContainerState,
) ([]Event, map[string]string, map[string]AlertState) {
	if !result.Supported {
		// An unknown version or a changed format is not evidence of "no updates", and it is not
		// evidence of an update either. Only the availability state is reported.
		return nil, nil, nil
	}
	events := make([]Event, 0, len(result.Updates)+len(result.Failures))
	updatedContainers := make(map[string]string, len(result.Updates))
	updatedAlerts := make(map[string]AlertState, len(result.Failures)+1)
	instanceID := container.ID
	instanceName := NormalizeName(container.Name)
	watchtowerResourceID := discovery.ContainerResourceID(nodeID, instanceID)
	failedContainers := make(map[string]struct{}, len(result.Failures))
	for _, failure := range result.Failures {
		if name := NormalizeName(failure.ContainerName); name != "" {
			failedContainers[name] = struct{}{}
		}
	}

	for _, update := range result.Updates {
		name := NormalizeName(update.ContainerName)
		if name == "" {
			continue
		}
		watched, found := watchedByName[name]
		key := watchKey(watched)
		if !found {
			key = "name:" + name
		}
		previous := prior.Containers[key]
		current := ContainerImage{
			Key:            key,
			ContainerID:    watched.ID,
			Name:           name,
			Image:          update.Image,
			ComposeProject: watched.ComposeProject,
			ComposeService: watched.ComposeService,
			LastSeenAt:     now,
		}
		if found {
			current.ResourceID = discovery.ContainerResourceID(nodeID, watched.ID)
			current.Digest = watched.ImageDigest
			if current.Image == "" {
				current.Image = watched.Image
			}
		}
		updateKey := updateDedupKey(instanceID, key, update)
		if previous.LastUpdateKey == updateKey {
			continue
		}
		updateID := idgen.NamespacedUUID("fleetops-watchtower-update", updateKey)
		payload := shared.UpdatePayload{
			Version:                     shared.PayloadVersion,
			UpdateID:                    updateID,
			WatchtowerContainerID:       instanceID,
			WatchtowerName:              instanceName,
			WatchtowerVersion:           state.Version,
			ContainerKey:                key,
			ContainerResourceID:         current.ResourceID,
			PreviousContainerResourceID: previous.ResourceID,
			ContainerName:               name,
			ComposeProject:              current.ComposeProject,
			ComposeService:              current.ComposeService,
			Image:                       current.Image,
			PreviousDigest:              previous.Digest,
			ImageDigest:                 current.Digest,
			Outcome:                     shared.OutcomeSucceeded,
			ScanAt:                      updateInstant(update.At, now),
			ObservedAt:                  now,
		}
		outcome, reason := updateOutcome(found, watched)
		if _, failed := failedContainers[name]; failed {
			// The log named a failed container. Even if it is running again by the time the
			// list is read, the update itself did not complete cleanly; report the failure
			// rather than a success the log contradicts.
			outcome = shared.OutcomeFailed
			reason = shared.ReasonUpdateFailed
		}
		payload.Outcome = outcome
		payload.Reason = reason
		eventType := contract.EventTypeWatchtowerUpdateDetected
		severity := contract.SeverityInfo
		resourceID := domain.ResourceID(current.ResourceID)
		if outcome == shared.OutcomeFailed {
			eventType = contract.EventTypeWatchtowerUpdateFailed
			severity = contract.SeverityError
		}
		if resourceID == "" {
			resourceID = watchtowerResourceID
		}
		event := Event{
			ID:         updateID,
			Type:       eventType,
			Severity:   severity,
			ResourceID: resourceID,
			Update:     &payload,
		}
		events = append(events, event)
		updatedContainers[key] = updateKey

		alertKey := alertKeyFor("update_failed", instanceID, key)
		alert, active := prior.Alerts[alertKey]
		if outcome == shared.OutcomeFailed {
			if !active || !alert.Active {
				alert = AlertState{
					Key:          alertKey,
					Active:       true,
					Since:        payload.ScanAt,
					LastEventID:  event.ID,
					LastUpdateID: updateID,
					ResourceID:   string(resourceID),
					Reason:       reason,
				}
			}
			updatedAlerts[alertKey] = alert
		} else if active && alert.Active {
			if recovery, ok := recoveryEvent(now, alert, &payload); ok {
				events = append(events, recovery)
			}
			alert.Active = false
			updatedAlerts[alertKey] = alert
		}
	}

	// A per-container failure is more specific than the session total. Reporting both would
	// create two alert episodes for one failed update, so the session failure is only used when
	// no container could be named.
	containerFailures := make([]ParsedFailure, 0, len(result.Failures))
	sessionFailures := make([]ParsedFailure, 0, 1)
	for _, failure := range result.Failures {
		if failure.ContainerName == "" {
			sessionFailures = append(sessionFailures, failure)
		} else {
			containerFailures = append(containerFailures, failure)
		}
	}
	if len(containerFailures) == 0 && len(sessionFailures) > 0 {
		// One session failure is one episode. The excerpt can carry both the `Session done`
		// total and an error line; they describe the same failed check.
		containerFailures = append(containerFailures, sessionFailures[0])
	}
	for _, failure := range containerFailures {
		name := NormalizeName(failure.ContainerName)
		watched, found := watchedByName[name]
		key := "session"
		resourceID := watchtowerResourceID
		containerName := instanceName
		previous := ContainerImage{}
		image := ""
		digest := ""
		if name != "" {
			key = watchKey(watched)
			if !found {
				key = "name:" + name
			}
			containerName = name
			previous = prior.Containers[key]
			if found {
				resourceID = discovery.ContainerResourceID(nodeID, watched.ID)
				image = watched.Image
				digest = watched.ImageDigest
			}
		}
		alertKey := alertKeyFor("update_failed", instanceID, key)
		if existing, ok := updatedAlerts[alertKey]; ok && existing.Active {
			continue
		}
		if existing, ok := prior.Alerts[alertKey]; ok && existing.Active {
			continue
		}
		at := updateInstant(failure.At, now)
		updateKey := instanceID + "|" + key + "|" + at.Format(time.RFC3339Nano) + "|failure"
		updateID := idgen.NamespacedUUID("fleetops-watchtower-failure", updateKey)
		payload := shared.UpdatePayload{
			Version:                     shared.PayloadVersion,
			UpdateID:                    updateID,
			WatchtowerContainerID:       instanceID,
			WatchtowerName:              instanceName,
			WatchtowerVersion:           state.Version,
			ContainerKey:                key,
			ContainerResourceID:         string(resourceID),
			PreviousContainerResourceID: previous.ResourceID,
			ContainerName:               containerName,
			ComposeProject:              currentProject(prior, key, watched, found),
			ComposeService:              currentService(prior, key, watched, found),
			Image:                       image,
			PreviousDigest:              previous.Digest,
			ImageDigest:                 digest,
			Outcome:                     shared.OutcomeFailed,
			Reason:                      shared.ReasonUpdateFailed,
			ScanAt:                      at,
			ObservedAt:                  now,
		}
		event := Event{
			ID:         updateID,
			Type:       contract.EventTypeWatchtowerUpdateFailed,
			Severity:   contract.SeverityError,
			ResourceID: domain.ResourceID(resourceID),
			Update:     &payload,
		}
		events = append(events, event)
		updatedAlerts[alertKey] = AlertState{
			Key:          alertKey,
			Active:       true,
			Since:        at,
			LastEventID:  event.ID,
			LastUpdateID: updateID,
			ResourceID:   string(resourceID),
			Reason:       shared.ReasonUpdateFailed,
		}
		updatedContainers[key] = updateKey
	}
	if len(result.Scans) > 0 && result.Scans[len(result.Scans)-1].Failed == 0 {
		sessionKey := alertKeyFor("update_failed", instanceID, "session")
		if alert, ok := prior.Alerts[sessionKey]; ok && alert.Active {
			latest := result.Scans[len(result.Scans)-1]
			updateID := idgen.NamespacedUUID("fleetops-watchtower-recovered",
				sessionKey+"|"+alert.Since.Format(time.RFC3339Nano))
			payload := shared.UpdatePayload{
				Version:               shared.PayloadVersion,
				UpdateID:              updateID,
				WatchtowerContainerID: instanceID,
				WatchtowerName:        instanceName,
				WatchtowerVersion:     state.Version,
				ContainerKey:          "session",
				ContainerResourceID:   watchtowerResourceID,
				ContainerName:         instanceName,
				Outcome:               shared.OutcomeSucceeded,
				Reason:                shared.ReasonSessionRecovered,
				ScanAt:                latest.At,
				ObservedAt:            now,
			}
			event := Event{
				ID: idgen.NamespacedUUID("fleetops-watchtower-alert",
					sessionKey+"|"+alert.Since.Format(time.RFC3339Nano)+"|recovered"),
				Type:       contract.EventTypeWatchtowerUpdateRecovered,
				Severity:   contract.SeverityInfo,
				ResourceID: domain.ResourceID(watchtowerResourceID),
				Update:     &payload,
			}
			events = append(events, event)
			alert.Active = false
			updatedAlerts[sessionKey] = alert
		}
	}
	return events, updatedContainers, updatedAlerts
}

// recoverHealthyUpdates closes an active update failure once the container is healthy again.
//
// The recovery cannot depend on a second `Found new` line: the same update line is already
// deduplicated and may not be read again. The container's current health is the evidence that
// the condition the alert described has cleared.
func (o *Observer) recoverHealthyUpdates(nodeID domain.NodeID, now time.Time, instanceID,
	instanceVersion string, next PriorState, watchedByKey map[string]adapters.ContainerState,
	observation *Observation) {
	prefix := "update_failed|" + instanceID + "|"
	justEmitted := make(map[string]struct{}, len(observation.Events))
	for _, event := range observation.Events {
		justEmitted[event.ID] = struct{}{}
	}
	for key, alert := range next.Alerts {
		if !alert.Active || !strings.HasPrefix(key, prefix) {
			continue
		}
		if _, emitted := justEmitted[alert.LastEventID]; emitted {
			// The failure was observed in this cycle. The container's health is the same
			// evidence that produced the failure, so it cannot also be the recovery; wait for
			// the next observation.
			continue
		}
		containerKey := strings.TrimPrefix(key, prefix)
		container, found := watchedByKey[containerKey]
		if !found || !isRunning(container) || strings.EqualFold(container.Health, "unhealthy") {
			continue
		}
		resourceID := domain.ResourceID(alert.ResourceID)
		if resourceID == "" {
			resourceID = discovery.ContainerResourceID(nodeID, container.ID)
		}
		updateID := alert.LastUpdateID
		if updateID == "" {
			updateID = idgen.NamespacedUUID("fleetops-watchtower-recovered",
				key+"|"+alert.Since.Format(time.RFC3339Nano))
		}
		payload := shared.UpdatePayload{
			Version:               shared.PayloadVersion,
			UpdateID:              updateID,
			WatchtowerContainerID: instanceID,
			WatchtowerVersion:     instanceVersion,
			ContainerKey:          containerKey,
			ContainerResourceID:   discovery.ContainerResourceID(nodeID, container.ID),
			ContainerName:         NormalizeName(container.Name),
			ComposeProject:        container.ComposeProject,
			ComposeService:        container.ComposeService,
			Image:                 container.Image,
			PreviousDigest:        container.ImageDigest,
			ImageDigest:           container.ImageDigest,
			Outcome:               shared.OutcomeSucceeded,
			Reason:                shared.ReasonHealthyAfterUpdate,
			ScanAt:                now,
			ObservedAt:            now,
		}
		event := Event{
			ID: idgen.NamespacedUUID("fleetops-watchtower-alert",
				key+"|"+alert.Since.Format(time.RFC3339Nano)+"|recovered"),
			Type:       contract.EventTypeWatchtowerUpdateRecovered,
			Severity:   contract.SeverityInfo,
			ResourceID: resourceID,
			Update:     &payload,
		}
		observation.Events = append(observation.Events, event)
		alert.Active = false
		next.Alerts[key] = alert
	}
}

// evaluateLiveness emits the inactivity and exit alerts and their recoveries.
func (o *Observer) evaluateLiveness(nodeID domain.NodeID, now time.Time,
	container adapters.ContainerState, state InstanceState, prior PriorState,
	next PriorState, observation *Observation,
) {
	instanceID := container.ID
	name := NormalizeName(container.Name)
	resourceID := discovery.ContainerResourceID(nodeID, instanceID)
	running := isRunning(container)

	if running {
		inactiveKey := alertKeyFor("inactive", instanceID, "")
		alert := next.Alerts[inactiveKey]
		// Inactivity is a claim about the log, so it is only made when the log was actually
		// understood. An exited container is a container-state fact and is still reported.
		if state.State == shared.StateAvailable {
			baseline := state.FirstSeenAt
			if state.LastActivityAt.After(baseline) {
				baseline = state.LastActivityAt
			}
			if state.LastScanAt.After(baseline) {
				baseline = state.LastScanAt
			}
			inactive := o.inactivity >= 0 && !baseline.IsZero() && now.Sub(baseline) > o.inactivity
			if inactive && !alert.Active {
				payload := shared.AlertPayload{
					Version:               shared.PayloadVersion,
					State:                 shared.AlertActive,
					Reason:                shared.ReasonInactive,
					Detail:                shared.DetailWatchtowerFound,
					WatchtowerContainerID: instanceID,
					WatchtowerName:        name,
					ResourceID:            string(resourceID),
					LastActivityAt:        optionalTime(state.LastActivityAt),
					ObservedAt:            now,
				}
				event := newAlertEvent(now, contract.EventTypeWatchtowerInactive,
					contract.SeverityWarning, resourceID, payload, nil)
				observation.Events = append(observation.Events, event)
				next.Alerts[inactiveKey] = AlertState{
					Key:         inactiveKey,
					Active:      true,
					Since:       now,
					LastEventID: event.ID,
					ResourceID:  string(resourceID),
					Reason:      shared.ReasonInactive,
				}
			} else if !inactive && alert.Active {
				payload := shared.AlertPayload{
					Version:               shared.PayloadVersion,
					State:                 shared.AlertCleared,
					Reason:                shared.ReasonResumed,
					WatchtowerContainerID: instanceID,
					WatchtowerName:        name,
					ResourceID:            string(resourceID),
					LastActivityAt:        optionalTime(state.LastActivityAt),
					ObservedAt:            now,
				}
				event := newAlertEvent(now, contract.EventTypeWatchtowerActivityResumed,
					contract.SeverityInfo, resourceID, payload, &alert)
				observation.Events = append(observation.Events, event)
				alert.Active = false
				next.Alerts[inactiveKey] = alert
			}
		}

		exitKey := alertKeyFor("instance_exited", instanceID, "")
		if alert, ok := next.Alerts[exitKey]; ok && alert.Active {
			payload := shared.AlertPayload{
				Version:               shared.PayloadVersion,
				State:                 shared.AlertCleared,
				Reason:                shared.ReasonStarted,
				WatchtowerContainerID: instanceID,
				WatchtowerName:        name,
				ResourceID:            string(resourceID),
				ObservedAt:            now,
			}
			event := newAlertEvent(now, contract.EventTypeWatchtowerInstanceRecovered,
				contract.SeverityInfo, resourceID, payload, &alert)
			observation.Events = append(observation.Events, event)
			alert.Active = false
			next.Alerts[exitKey] = alert
		}
		return
	}

	previous, seen := prior.Instances[instanceID]
	exitKey := alertKeyFor("instance_exited", instanceID, "")
	alert := next.Alerts[exitKey]
	if seen && previous.Running && !alert.Active {
		payload := shared.AlertPayload{
			Version:               shared.PayloadVersion,
			State:                 shared.AlertActive,
			Reason:                shared.ReasonExited,
			Detail:                state.Detail,
			WatchtowerContainerID: instanceID,
			WatchtowerName:        name,
			ResourceID:            string(resourceID),
			LastActivityAt:        optionalTime(state.LastActivityAt),
			ObservedAt:            now,
		}
		event := newAlertEvent(now, contract.EventTypeWatchtowerInstanceExited,
			contract.SeverityError, resourceID, payload, nil)
		observation.Events = append(observation.Events, event)
		next.Alerts[exitKey] = AlertState{
			Key:         exitKey,
			Active:      true,
			Since:       now,
			LastEventID: event.ID,
			ResourceID:  string(resourceID),
			Reason:      shared.ReasonExited,
		}
	}
}

// observationEvent builds the periodic observation event.
func observationEvent(now time.Time, observation *Observation) Event {
	payload := shared.ObservationPayload{
		Version:     shared.PayloadVersion,
		State:       stateVocabulary(observation.State),
		Detail:      observation.Detail,
		CollectedAt: now,
		Instances:   observation.Instances,
		Scans:       observation.Scans,
	}
	return Event{
		ID: idgen.NamespacedUUID("fleetops-watchtower-observed",
			observationKey(observation)+"|"+now.Format(time.RFC3339Nano)),
		Type:     contract.EventTypeWatchtowerObserved,
		Severity: contract.SeverityInfo,
		Observed: &payload,
	}
}

// recoveryEvent builds the matching recovery for one active alert.
func recoveryEvent(now time.Time, alert AlertState,
	update *shared.UpdatePayload) (Event, bool) {
	resourceID := domain.ResourceID(alert.ResourceID)
	if resourceID == "" {
		return Event{}, false
	}
	reason := shared.ReasonResumed
	eventType := contract.EventTypeWatchtowerActivityResumed
	switch {
	case strings.HasPrefix(alert.Key, "update_failed|"):
		eventType = contract.EventTypeWatchtowerUpdateRecovered
		payload := shared.UpdatePayload{
			Version:    shared.PayloadVersion,
			UpdateID:   alert.LastUpdateID,
			Outcome:    shared.OutcomeSucceeded,
			Reason:     reason,
			ScanAt:     now,
			ObservedAt: now,
		}
		if payload.UpdateID == "" {
			payload.UpdateID = idgen.NamespacedUUID("fleetops-watchtower-recovered", alert.Key+"|"+alert.Since.Format(time.RFC3339Nano))
		}
		if update != nil {
			payload.WatchtowerContainerID = update.WatchtowerContainerID
			payload.WatchtowerName = update.WatchtowerName
			payload.ContainerKey = update.ContainerKey
			payload.ContainerResourceID = update.ContainerResourceID
			payload.ContainerName = update.ContainerName
			payload.Image = update.Image
			payload.ImageDigest = update.ImageDigest
		}
		return Event{
			ID: idgen.NamespacedUUID("fleetops-watchtower-alert",
				alert.Key+"|"+alert.Since.Format(time.RFC3339Nano)+"|recovered"),
			Type:       eventType,
			Severity:   contract.SeverityInfo,
			ResourceID: resourceID,
			Update:     &payload,
		}, true
	case strings.HasPrefix(alert.Key, "instance_exited|"):
		eventType = contract.EventTypeWatchtowerInstanceRecovered
	}
	payload := shared.AlertPayload{
		Version:               shared.PayloadVersion,
		State:                 shared.AlertCleared,
		Reason:                reason,
		WatchtowerContainerID: updateWatchtowerID(update),
		WatchtowerName:        updateWatchtowerName(update),
		ResourceID:            string(resourceID),
		ObservedAt:            now,
	}
	if payload.WatchtowerContainerID == "" {
		// The alert key carries the instance id; use it directly for a recovery that has no
		// update payload to borrow the identity from.
		parts := strings.Split(alert.Key, "|")
		if len(parts) >= 2 {
			payload.WatchtowerContainerID = parts[1]
		}
	}
	return Event{
		ID: idgen.NamespacedUUID("fleetops-watchtower-alert",
			alert.Key+"|"+alert.Since.Format(time.RFC3339Nano)+"|recovery"),
		Type:       eventType,
		Severity:   contract.SeverityInfo,
		ResourceID: resourceID,
		Alert:      &payload,
	}, true
}

func newAlertEvent(now time.Time, eventType contract.EventType,
	severity contract.Severity, resourceID domain.ResourceID, payload shared.AlertPayload,
	prior *AlertState) Event {
	event := Event{
		ID: idgen.NamespacedUUID("fleetops-watchtower-alert",
			string(eventType)+"|"+string(resourceID)+"|"+payload.Reason+"|"+now.Format(time.RFC3339Nano)),
		Type:       eventType,
		Severity:   severity,
		ResourceID: resourceID,
		Alert:      &payload,
	}
	if prior != nil && prior.LastEventID != "" {
		event.ID = idgen.NamespacedUUID("fleetops-watchtower-alert",
			prior.Key+"|"+prior.Since.Format(time.RFC3339Nano)+"|recovered")
	}
	return event
}

func sharedInstanceOf(container adapters.ContainerState, state InstanceState, result ParsedLogs) shared.Instance {
	instance := shared.Instance{
		ContainerID:    container.ID,
		Name:           NormalizeName(container.Name),
		Image:          container.Image,
		Version:        state.Version,
		VersionKnown:   state.VersionKnown,
		Status:         container.Status,
		Health:         container.Health,
		ComposeProject: container.ComposeProject,
		ComposeService: container.ComposeService,
		LogFormat:      state.Format,
		LastActivityAt: optionalTime(state.LastActivityAt),
		LastScanAt:     optionalTime(state.LastScanAt),
		FirstSeenAt:    optionalTime(state.FirstSeenAt),
	}
	if len(result.Scans) > 0 {
		latest := result.Scans[len(result.Scans)-1]
		instance.LatestScanSummary = &latest
	}
	return instance
}

func currentContainerImages(nodeID domain.NodeID, containers []adapters.ContainerState,
	instances []adapters.ContainerState, prior PriorState, now time.Time) map[string]ContainerImage {
	instanceIDs := make(map[string]struct{}, len(instances))
	for _, instance := range instances {
		instanceIDs[instance.ID] = struct{}{}
	}
	images := make(map[string]ContainerImage, len(containers))
	for _, container := range containers {
		if _, isInstance := instanceIDs[container.ID]; isInstance {
			continue
		}
		if strings.TrimSpace(container.ID) == "" {
			continue
		}
		key := watchKey(container)
		image := ContainerImage{
			Key:            key,
			ContainerID:    container.ID,
			ResourceID:     discovery.ContainerResourceID(nodeID, container.ID),
			Name:           NormalizeName(container.Name),
			Image:          container.Image,
			Digest:         container.ImageDigest,
			ComposeProject: container.ComposeProject,
			ComposeService: container.ComposeService,
			LastSeenAt:     now,
		}
		if previous, ok := prior.Containers[key]; ok {
			// The dedup key of the last emitted update survives a cycle. Docker's `since` is
			// inclusive, so the update line can be re-read; without this the same update would
			// become a second event.
			image.LastUpdateKey = previous.LastUpdateKey
		}
		images[key] = image
	}
	return images
}

func indexWatchedContainers(containers []adapters.ContainerState,
	instances []adapters.ContainerState) (map[string]adapters.ContainerState, map[string]adapters.ContainerState) {
	instanceIDs := make(map[string]struct{}, len(instances))
	for _, instance := range instances {
		instanceIDs[instance.ID] = struct{}{}
	}
	byName := make(map[string]adapters.ContainerState, len(containers))
	byKey := make(map[string]adapters.ContainerState, len(containers))
	for _, container := range containers {
		if _, isInstance := instanceIDs[container.ID]; isInstance {
			continue
		}
		if name := NormalizeName(container.Name); name != "" {
			byName[name] = container
		}
		byKey[watchKey(container)] = container
	}
	return byName, byKey
}

func watchKey(container adapters.ContainerState) string {
	project := strings.TrimSpace(container.ComposeProject)
	service := strings.TrimSpace(container.ComposeService)
	if project != "" && service != "" {
		return "compose:" + project + "/" + service
	}
	name := NormalizeName(container.Name)
	if name == "" {
		name = container.ID
	}
	return "name:" + name
}

func updateOutcome(found bool, container adapters.ContainerState) (string, string) {
	if !found {
		return shared.OutcomeSucceeded, ""
	}
	if strings.EqualFold(container.Health, "unhealthy") {
		return shared.OutcomeFailed, shared.ReasonUnhealthyAfterUpdate
	}
	if !isRunning(container) {
		return shared.OutcomeFailed, shared.ReasonContainerNotRunning
	}
	return shared.OutcomeSucceeded, ""
}

func isRunning(container adapters.ContainerState) bool {
	return strings.EqualFold(strings.TrimSpace(container.Status), "running")
}

func stateForError(err error) adapters.CapabilityState {
	switch {
	case errors.Is(err, adapters.ErrPermissionDenied):
		return adapters.CapabilityStatePermissionDenied
	case errors.Is(err, adapters.ErrCapabilityRestricted):
		return adapters.CapabilityStateRestricted
	case errors.Is(err, adapters.ErrUnsupportedVersion):
		return adapters.CapabilityStateUnsupportedVersion
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		return adapters.CapabilityStateUnavailable
	default:
		return adapters.CapabilityStateFailed
	}
}

// unsupportedState maps a parser refusal onto the capability state an operator should see.
//
// An unknown or changed log format is a read that produced no trustworthy evidence; an unknown
// or out-of-range version is an incompatibility. Collapsing both into "unsupported version"
// would send an operator to upgrade Watchtower when the actual problem is the log format.
func unsupportedState(detail string) adapters.CapabilityState {
	switch detail {
	case shared.DetailLogFormatUnknown, shared.DetailLogFormatChanged:
		return adapters.CapabilityStateFailed
	default:
		return adapters.CapabilityStateUnsupportedVersion
	}
}

// stateVocabulary maps the Agent capability state onto the contract collector vocabulary.
func stateVocabulary(state adapters.CapabilityState) string {
	switch state {
	case adapters.CapabilityStateAvailable:
		return shared.StateAvailable
	case adapters.CapabilityStateUnavailable:
		return shared.StateNotInstalled
	case adapters.CapabilityStatePermissionDenied:
		return shared.StatePermissionDenied
	case adapters.CapabilityStateRestricted:
		return shared.StateRestricted
	case adapters.CapabilityStateUnsupportedVersion:
		return shared.StateUnsupportedVersion
	case adapters.CapabilityStateFailed:
		return shared.StateQueryFailed
	default:
		return shared.StateQueryFailed
	}
}

func updateDedupKey(instanceID, key string, update ParsedUpdate) string {
	return instanceID + "|" + key + "|" + updateInstant(update.At, time.Time{}).Format(time.RFC3339Nano) +
		"|" + update.Image
}

func updateInstant(at, fallback time.Time) time.Time {
	if at.IsZero() {
		return fallback
	}
	return at.UTC()
}

func laterTime(left, right time.Time) time.Time {
	if right.After(left) {
		return right.UTC()
	}
	return left
}

func optionalTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	utc := value.UTC()
	return &utc
}

func alertKeyFor(kind, instanceID, key string) string {
	return kind + "|" + instanceID + "|" + key
}

func observationKey(observation *Observation) string {
	type keyDocument struct {
		State     adapters.CapabilityState `json:"state"`
		Detail    string                   `json:"detail"`
		Instances []shared.Instance        `json:"instances"`
		Scans     []shared.ScanSummary     `json:"scans"`
	}
	encoded, err := json.Marshal(keyDocument{
		State:     observation.State,
		Detail:    observation.Detail,
		Instances: observation.Instances,
		Scans:     observation.Scans,
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func trimScans(scans []shared.ScanSummary) []shared.ScanSummary {
	if len(scans) <= shared.MaxScans {
		return scans
	}
	ordered := append([]shared.ScanSummary(nil), scans...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].At.Before(ordered[j].At) })
	return ordered[len(ordered)-shared.MaxScans:]
}

func stateMap(states []InstanceState) map[string]InstanceState {
	out := make(map[string]InstanceState, len(states))
	for _, state := range states {
		if state.ContainerID == "" {
			continue
		}
		out[state.ContainerID] = state
	}
	return out
}

func updatesOf(events []Event) []shared.UpdatePayload {
	out := make([]shared.UpdatePayload, 0, len(events))
	for _, event := range events {
		if event.Update == nil {
			continue
		}
		switch event.Type {
		case contract.EventTypeWatchtowerUpdateDetected, contract.EventTypeWatchtowerUpdateFailed:
			out = append(out, *event.Update)
		default:
			continue
		}
	}
	return out
}

func normalizePrior(prior PriorState) PriorState {
	if prior.Instances == nil {
		prior.Instances = map[string]InstanceState{}
	}
	if prior.Containers == nil {
		prior.Containers = map[string]ContainerImage{}
	}
	if prior.Alerts == nil {
		prior.Alerts = map[string]AlertState{}
	}
	return prior
}

func currentProject(prior PriorState, key string, watched adapters.ContainerState, found bool) string {
	if found {
		return watched.ComposeProject
	}
	if existing, ok := prior.Containers[key]; ok {
		return existing.ComposeProject
	}
	return ""
}

func currentService(prior PriorState, key string, watched adapters.ContainerState, found bool) string {
	if found {
		return watched.ComposeService
	}
	if existing, ok := prior.Containers[key]; ok {
		return existing.ComposeService
	}
	return ""
}

func updateWatchtowerID(update *shared.UpdatePayload) string {
	if update == nil {
		return ""
	}
	return update.WatchtowerContainerID
}

func updateWatchtowerName(update *shared.UpdatePayload) string {
	if update == nil {
		return ""
	}
	return update.WatchtowerName
}
