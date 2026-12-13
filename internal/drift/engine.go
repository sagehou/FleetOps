package drift

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Store persists the confirmed baseline and the pending drift episodes.
//
// The interface is deliberately narrow: the engine owns the debounce rules and the store only
// records durable state. A test uses an in-memory implementation; the Agent uses its own SQLite
// database, so a restart keeps both the baseline and an already-announced episode.
type Store interface {
	// LoadFingerprints returns every confirmed baseline keyed by Fingerprint.KeyOf().
	LoadFingerprints(ctx context.Context) (map[string]Fingerprint, error)
	// SaveFingerprint stores or replaces one confirmed baseline.
	SaveFingerprint(ctx context.Context, fingerprint Fingerprint) error
	// DeleteFingerprint removes one confirmed baseline after an expected removal.
	DeleteFingerprint(ctx context.Context, key string) error

	// LoadPending returns every pending episode keyed by Fingerprint.KeyOf().
	LoadPending(ctx context.Context) (map[string]Pending, error)
	// SavePending stores or replaces one episode.
	SavePending(ctx context.Context, pending Pending) error
	// DeletePending removes an episode that was recovered or confirmed.
	DeletePending(ctx context.Context, key string) error

	// KindInitialized reports whether the first complete observation of a kind established its
	// baseline. Without this flag a new container would look like an addition on the very first
	// collection.
	KindInitialized(ctx context.Context, kind Kind) (bool, error)
	// MarkKindInitialized records the first complete observation of a kind.
	MarkKindInitialized(ctx context.Context, kind Kind, at time.Time) error
}

// Pending is one debounced drift episode.
//
// Fingerprint holds the current observed state so a later observation can be compared with the
// drift, and so a recovery does not need the baseline to be rewritten. Redacted values only:
// the Fingerprint was normalised before it reached here.
type Pending struct {
	Fingerprint Fingerprint `json:"fingerprint"`
	Change      Change      `json:"change"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
	Occurrences int         `json:"occurrences"`
	// Alerted records that the debounce window elapsed and the detected event was published.
	Alerted bool `json:"alerted"`
}

// Observation is one collector's complete or partial view of a kind.
type Observation struct {
	// Kind is the fingerprint kind this observation covers.
	Kind Kind
	// Complete reports that Items is the whole truth for this kind. Only a complete observation
	// may infer a removal: a failed collector must never look like an empty host.
	Complete bool
	// Expected marks a configuration change the Control Plane made deliberately, for example a
	// new accepted policy revision. An expected change is adopted immediately, recorded at info
	// severity and never debounced as an unplanned edit.
	Expected bool
	// Items are the observed fingerprints.
	Items []Fingerprint
	// FailedKeys are resources the collector tried but could not read. They are neither present
	// nor removed, so a single unreadable file does not suppress the rest of the kind.
	FailedKeys []string
}

// Result describes what one Observe call changed.
type Result struct {
	Changes     []Change
	Events      []domain.Event
	Initialized []Kind
	Pending     int
}

// Config configures an Engine.
type Config struct {
	// NodeID is the node the fingerprints belong to. It is part of every event.
	NodeID domain.NodeID
	// Store is required.
	Store Store
	// Window is how long an unplanned change must persist before it is announced.
	Window time.Duration
	// Threshold is how many observations the change must be seen in before it is announced.
	Threshold int
	// MaxDiffLines and MaxDiffBytes bound the content portion of a diff.
	MaxDiffLines int
	MaxDiffBytes int
	// Now supplies the clock. A nil function uses UTC system time.
	Now func() time.Time
	// Source is the event source. Empty uses "agent_drift".
	Source string
}

// Engine compares observations with the confirmed baseline and debounces unplanned changes.
//
// It is safe for concurrent use, although the Agent calls it from one loop. The mutex also keeps
// a test that drives two observations concurrently from corrupting the in-memory mirror.
type Engine struct {
	config Config
	source string

	mu          sync.Mutex
	loaded      bool
	baselines   map[string]Fingerprint
	pending     map[string]Pending
	initialized map[Kind]bool
}

// ErrNilStore reports a missing store.
var ErrNilStore = errors.New("drift store is required")

// New validates the configuration.
func New(config Config) (*Engine, error) {
	if config.Store == nil {
		return nil, ErrNilStore
	}
	if config.NodeID == "" {
		return nil, errors.New("drift node id is required")
	}
	if config.Window < 0 {
		return nil, errors.New("drift window must not be negative")
	}
	if config.Threshold < 0 {
		return nil, errors.New("drift threshold must not be negative")
	}
	if config.Threshold == 0 {
		config.Threshold = 1
	}
	if config.MaxDiffLines <= 0 {
		config.MaxDiffLines = MaxDiffLines
	}
	if config.MaxDiffBytes <= 0 {
		config.MaxDiffBytes = MaxDiffBytes
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	source := config.Source
	if source == "" {
		source = "agent_drift"
	}
	return &Engine{
		config:      config,
		source:      source,
		baselines:   make(map[string]Fingerprint),
		pending:     make(map[string]Pending),
		initialized: make(map[Kind]bool),
	}, nil
}

// load reads the durable baseline and pending episodes once.
func (e *Engine) load(ctx context.Context) error {
	if e.loaded {
		return nil
	}
	baselines, err := e.config.Store.LoadFingerprints(ctx)
	if err != nil {
		return fmt.Errorf("load drift baselines: %w", err)
	}
	pending, err := e.config.Store.LoadPending(ctx)
	if err != nil {
		return fmt.Errorf("load pending drift: %w", err)
	}
	if baselines == nil {
		baselines = make(map[string]Fingerprint)
	}
	if pending == nil {
		pending = make(map[string]Pending)
	}
	for _, baseline := range baselines {
		if baseline.Version != Version || !baseline.Kind.Valid() || baseline.Key == "" {
			return fmt.Errorf("stored drift baseline %q has an unsupported schema", baseline.Key)
		}
	}
	for key, episode := range pending {
		// A removal episode deliberately has no current fingerprint: the resource is absent.
		// Its identity and classification come from the change itself.
		if episode.Change.Key == "" || !episode.Change.Kind.Valid() ||
			!episode.Change.Type.Valid() || !episode.Change.Classification.Valid() ||
			episode.Change.DiffDigest == "" || episode.Occurrences < 1 {
			return fmt.Errorf("stored drift episode %q is invalid", key)
		}
	}
	e.baselines = baselines
	e.pending = pending
	e.loaded = true
	return nil
}

// Observe compares one observation set with the baseline and publishes due events.
//
// The publish callback is where durability lives: the engine marks an episode announced only
// after publish returns nil, so a failed outbox write is retried on the next observation with the
// same deterministic event id. A nil callback is the in-memory case (tests) and is treated as a
// successful publish.
func (e *Engine) Observe(ctx context.Context, observations []Observation,
	publish func(domain.Event) error) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.load(ctx); err != nil {
		return Result{}, err
	}

	now := e.config.Now().UTC()
	var result Result
	seenKinds := make(map[Kind]struct{}, len(observations))

	for _, observation := range observations {
		if !observation.Kind.Valid() {
			return result, fmt.Errorf("undeclared observation kind %q", observation.Kind)
		}
		if _, duplicate := seenKinds[observation.Kind]; duplicate {
			return result, fmt.Errorf("kind %q is observed twice in one cycle", observation.Kind)
		}
		seenKinds[observation.Kind] = struct{}{}
		if err := e.observeKind(ctx, observation, now, publish, &result); err != nil {
			return result, err
		}
	}
	result.Pending = len(e.pending)
	return result, nil
}

// observeKind applies one kind's observation.
func (e *Engine) observeKind(ctx context.Context, observation Observation, now time.Time,
	publish func(domain.Event) error, result *Result) error {
	current := make(map[string]Fingerprint, len(observation.Items))
	for _, item := range observation.Items {
		if item.Kind != observation.Kind {
			return fmt.Errorf("fingerprint %q has kind %q, observation is %q",
				item.Key, item.Kind, observation.Kind)
		}
		if item.Version != Version {
			return fmt.Errorf("fingerprint %q has unsupported version %q", item.Key, item.Version)
		}
		key := item.KeyOf()
		if _, duplicate := current[key]; duplicate {
			return fmt.Errorf("fingerprint %q is observed twice", item.Key)
		}
		current[key] = item
	}

	initialized := e.initialized[observation.Kind]
	if !initialized {
		stored, err := e.config.Store.KindInitialized(ctx, observation.Kind)
		if err != nil {
			return fmt.Errorf("read drift kind state: %w", err)
		}
		if stored {
			initialized = true
			e.initialized[observation.Kind] = true
		} else if e.hasBaseline(observation.Kind) {
			// A database written before the initialised marker was introduced still has a
			// baseline; treat it as established instead of re-baselining silently.
			initialized = true
			e.initialized[observation.Kind] = true
			if err := e.config.Store.MarkKindInitialized(ctx, observation.Kind, now); err != nil {
				return fmt.Errorf("mark drift kind initialised: %w", err)
			}
		}
	}
	if !initialized {
		if !observation.Complete {
			// The first collection could not read the host. Nothing is baselined and nothing is
			// reported: "we could not ask" is not "there is nothing".
			return nil
		}
		for _, item := range observation.Items {
			if err := e.config.Store.SaveFingerprint(ctx, item); err != nil {
				return fmt.Errorf("establish drift baseline %q: %w", item.Key, err)
			}
			e.baselines[item.KeyOf()] = item
		}
		if err := e.config.Store.MarkKindInitialized(ctx, observation.Kind, now); err != nil {
			return fmt.Errorf("mark drift kind initialised: %w", err)
		}
		e.initialized[observation.Kind] = true
		result.Initialized = append(result.Initialized, observation.Kind)
		return nil
	}

	keys := make([]string, 0, len(current))
	for key := range current {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		item := current[key]
		previous, hasPrevious := e.baselines[key]
		if !hasPrevious {
			if observation.Expected {
				if err := e.emitExpected(ctx, nil, &item, now, publish, result); err != nil {
					return err
				}
				continue
			}
			change, _ := Compare(nil, &item)
			if err := e.recordUnplanned(ctx, change, item, now, publish, result); err != nil {
				return err
			}
			continue
		}

		change, changed := CompareWithLimits(&previous, &item, e.config.MaxDiffLines, e.config.MaxDiffBytes)
		if !changed {
			if err := e.recovered(ctx, key, now, publish, result); err != nil {
				return err
			}
			continue
		}
		if observation.Expected {
			if err := e.emitExpected(ctx, &previous, &item, now, publish, result); err != nil {
				return err
			}
			continue
		}
		change.Classification = ClassificationUnplanned
		change.DiffDigest = changeDigest(change)
		if err := e.recordUnplanned(ctx, change, item, now, publish, result); err != nil {
			return err
		}
	}

	if !observation.Complete {
		return nil
	}
	failed := make(map[string]struct{}, len(observation.FailedKeys))
	for _, key := range observation.FailedKeys {
		failed[StorageKey(observation.Kind, key)] = struct{}{}
	}
	baselineKeys := make([]string, 0, len(e.baselines))
	for key, baseline := range e.baselines {
		if baseline.Kind != observation.Kind {
			continue
		}
		if _, present := current[key]; present {
			continue
		}
		if _, unknown := failed[key]; unknown {
			// The collector could not read this resource. It is not evidence of removal.
			continue
		}
		baselineKeys = append(baselineKeys, key)
	}
	sort.Strings(baselineKeys)
	for _, key := range baselineKeys {
		previous := e.baselines[key]
		change, _ := Compare(&previous, nil)
		if observation.Expected {
			if err := e.emitExpected(ctx, &previous, nil, now, publish, result); err != nil {
				return err
			}
			continue
		}
		if err := e.recordUnplanned(ctx, change, Fingerprint{}, now, publish, result); err != nil {
			return err
		}
	}

	// A resource that was added and then disappeared before the debounce window elapsed has no
	// baseline to compare with. Its pending episode is a return to non-existence, not a removal:
	// clear it (and announce the clearance only if the addition had already been announced).
	pendingKeys := make([]string, 0, len(e.pending))
	for key, episode := range e.pending {
		if episode.Change.Kind != observation.Kind {
			continue
		}
		if _, present := current[key]; present {
			continue
		}
		if _, hasBaseline := e.baselines[key]; hasBaseline {
			// Handled by the removal path above.
			continue
		}
		if _, unknown := failed[key]; unknown {
			continue
		}
		pendingKeys = append(pendingKeys, key)
	}
	sort.Strings(pendingKeys)
	for _, key := range pendingKeys {
		if err := e.recovered(ctx, key, now, publish, result); err != nil {
			return err
		}
	}
	return nil
}

// recordUnplanned updates the debounce episode for one unplanned change.
func (e *Engine) recordUnplanned(ctx context.Context, change Change, current Fingerprint,
	now time.Time, publish func(domain.Event) error, result *Result) error {
	key := StorageKey(change.Kind, change.Key)
	episode, exists := e.pending[key]
	if exists && episode.Change.DiffDigest == change.DiffDigest {
		episode.Occurrences++
		episode.LastSeen = now
		episode.Change = change
		if current.Key != "" {
			episode.Fingerprint = current
		}
	} else {
		episode = Pending{
			Fingerprint: current,
			Change:      change,
			FirstSeen:   now,
			LastSeen:    now,
			Occurrences: 1,
		}
	}
	if err := e.config.Store.SavePending(ctx, episode); err != nil {
		return fmt.Errorf("store pending drift %q: %w", change.Key, err)
	}
	e.pending[key] = episode
	result.Changes = append(result.Changes, change)

	if episode.Alerted {
		return nil
	}
	if episode.Occurrences < e.config.Threshold || now.Sub(episode.FirstSeen) < e.config.Window {
		return nil
	}
	event := e.detectedEvent(episode, now)
	if publish != nil {
		if err := publish(event); err != nil {
			return fmt.Errorf("publish drift event %q: %w", change.Key, err)
		}
	}
	episode.Alerted = true
	if err := e.config.Store.SavePending(ctx, episode); err != nil {
		return fmt.Errorf("mark drift announced %q: %w", change.Key, err)
	}
	e.pending[key] = episode
	result.Events = append(result.Events, event)
	return nil
}

// emitExpected adopts an expected change immediately and records it at info severity.
func (e *Engine) emitExpected(ctx context.Context, previous, current *Fingerprint,
	now time.Time, publish func(domain.Event) error, result *Result) error {
	change, changed := CompareWithLimits(previous, current, e.config.MaxDiffLines, e.config.MaxDiffBytes)
	if !changed {
		return nil
	}
	change.Classification = ClassificationExpected
	change.DiffDigest = changeDigest(change)
	event := e.expectedEvent(change, now)
	if publish != nil {
		if err := publish(event); err != nil {
			return fmt.Errorf("publish expected drift %q: %w", change.Key, err)
		}
	}
	key := StorageKey(change.Kind, change.Key)
	if current == nil {
		if err := e.config.Store.DeleteFingerprint(ctx, key); err != nil {
			return fmt.Errorf("delete expected baseline %q: %w", change.Key, err)
		}
		delete(e.baselines, key)
	} else {
		if err := e.config.Store.SaveFingerprint(ctx, *current); err != nil {
			return fmt.Errorf("confirm expected baseline %q: %w", change.Key, err)
		}
		e.baselines[key] = *current
	}
	if episode, exists := e.pending[key]; exists {
		if episode.Alerted {
			cleared := e.clearedEvent(episode, now)
			if publish != nil {
				if err := publish(cleared); err != nil {
					return fmt.Errorf("publish drift clearance %q: %w", change.Key, err)
				}
			}
			result.Events = append(result.Events, cleared)
		}
		if err := e.config.Store.DeletePending(ctx, key); err != nil {
			return fmt.Errorf("delete pending drift %q: %w", change.Key, err)
		}
		delete(e.pending, key)
	}
	result.Changes = append(result.Changes, change)
	result.Events = append(result.Events, event)
	return nil
}

// recovered clears a pending episode whose resource returned to its baseline.
func (e *Engine) recovered(ctx context.Context, key string, now time.Time,
	publish func(domain.Event) error, result *Result) error {
	episode, exists := e.pending[key]
	if !exists {
		return nil
	}
	if episode.Alerted {
		event := e.clearedEvent(episode, now)
		if publish != nil {
			if err := publish(event); err != nil {
				return fmt.Errorf("publish drift clearance %q: %w", episode.Change.Key, err)
			}
		}
		result.Events = append(result.Events, event)
	}
	if err := e.config.Store.DeletePending(ctx, key); err != nil {
		return fmt.Errorf("delete recovered drift %q: %w", episode.Change.Key, err)
	}
	delete(e.pending, key)
	return nil
}

// Confirm adopts the current observed state as the new baseline.
//
// It is the service-level hook for an operator decision and for the future approval flow. A
// confirmed change is no longer drift; it produces no event. Confirming a removal deletes the
// baseline, which is how "this resource is intentionally gone" is expressed.
func (e *Engine) Confirm(ctx context.Context, key string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.load(ctx); err != nil {
		return err
	}
	episode, exists := e.pending[key]
	if !exists {
		return nil
	}
	if episode.Change.Type == ChangeRemoved {
		if err := e.config.Store.DeleteFingerprint(ctx, key); err != nil {
			return fmt.Errorf("delete confirmed baseline: %w", err)
		}
		delete(e.baselines, key)
	} else {
		if err := e.config.Store.SaveFingerprint(ctx, episode.Fingerprint); err != nil {
			return fmt.Errorf("confirm drift baseline: %w", err)
		}
		e.baselines[key] = episode.Fingerprint
	}
	if err := e.config.Store.DeletePending(ctx, key); err != nil {
		return fmt.Errorf("delete confirmed drift: %w", err)
	}
	delete(e.pending, key)
	return nil
}

// detectedEvent builds the unplanned detection event.
func (e *Engine) detectedEvent(episode Pending, now time.Time) domain.Event {
	return e.event(episode.Change, contract.EventTypeConfigDriftDetected, contract.SeverityWarning,
		episode.Occurrences, episode.FirstSeen, now)
}

// expectedEvent builds the info-level event for an expected rollout.
func (e *Engine) expectedEvent(change Change, now time.Time) domain.Event {
	return e.event(change, contract.EventTypeConfigDriftDetected, contract.SeverityInfo, 1, time.Time{}, now)
}

// clearedEvent builds the recovery event for an announced episode.
//
// The change type is recovered, not the type of the episode that ended: the Control Plane
// validates the two against each other, and a "cleared" event carrying "modified" would be
// ambiguous evidence.
func (e *Engine) clearedEvent(episode Pending, now time.Time) domain.Event {
	change := episode.Change
	change.Type = ChangeRecovered
	change.Fields = nil
	change.Content = nil
	change.Classification = ClassificationUnplanned
	change.DiffDigest = changeDigest(change)
	return e.event(change, contract.EventTypeConfigDriftCleared, contract.SeverityInfo,
		episode.Occurrences, episode.FirstSeen, now)
}

// event assembles one domain event with a deterministic id.
func (e *Engine) event(change Change, eventType contract.EventType, severity contract.Severity,
	occurrence int, episodeStart time.Time, now time.Time) domain.Event {
	nodeID := e.config.NodeID
	event := domain.Event{
		ID:         deriveEventID(e.config.NodeID, change, eventType, episodeStart),
		Type:       domain.EventType(eventType),
		Severity:   domain.Severity(severity),
		OccurredAt: domain.Timestamp(now.UTC()),
		NodeID:     &nodeID,
		Source:     e.source,
		Payload:    payloadMap(change.Payload(occurrence, e.config.Window)),
	}
	if change.ResourceID != "" {
		resourceID := domain.ResourceID(change.ResourceID)
		event.ResourceID = &resourceID
	}
	return event
}

// deriveEventID builds a deterministic UUID from the episode identity.
//
// A retried publish therefore produces the same event id, which the Control Plane deduplicates
// instead of showing the operator the same drift twice. A genuinely new episode differs by its
// first-seen instant.
func deriveEventID(nodeID domain.NodeID, change Change, eventType contract.EventType,
	episodeStart time.Time) domain.EventID {
	digest := sha256.New()
	digest.Write([]byte("fleetops-drift-event\x00"))
	digest.Write([]byte(nodeID))
	digest.Write([]byte{0})
	digest.Write([]byte(change.Kind))
	digest.Write([]byte{0})
	digest.Write([]byte(change.Key))
	digest.Write([]byte{0})
	digest.Write([]byte(eventType))
	digest.Write([]byte{0})
	digest.Write([]byte(change.DiffDigest))
	digest.Write([]byte{0})
	digest.Write([]byte(strconv.FormatInt(episodeStart.UTC().UnixNano(), 10)))
	sum := digest.Sum(nil)
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80
	hexed := make([]byte, 32)
	hex.Encode(hexed, raw[:])
	return domain.EventID(fmt.Sprintf("%s-%s-%s-%s-%s",
		hexed[0:8], hexed[8:12], hexed[12:16], hexed[16:20], hexed[20:32]))
}

// payloadMap converts a typed payload into the event map shape.
func payloadMap(payload Payload) map[string]any {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return map[string]any{"fingerprint_version": Version}
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return map[string]any{"fingerprint_version": Version}
	}
	return decoded
}

// hasBaseline reports whether any baseline exists for one kind.
func (e *Engine) hasBaseline(kind Kind) bool {
	for _, baseline := range e.baselines {
		if baseline.Kind == kind {
			return true
		}
	}
	return false
}
