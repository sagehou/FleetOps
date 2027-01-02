// Package agent assembles the Agent runtime.
//
// This package is the seam between the process entrypoint and the loops: it opens
// local state, loads the accepted configuration revision, builds the scheduler and
// performs an ordered shutdown. It deliberately contains no collection logic and no
// host access, so everything below it stays independently testable with fakes.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/files"
	"github.com/sagehou/FleetOps/internal/agent/health"
	agentlogs "github.com/sagehou/FleetOps/internal/agent/logs"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	agentwatchtower "github.com/sagehou/FleetOps/internal/agent/watchtower"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
)

// DefaultShutdownTimeout bounds how long shutdown waits for loops and a flush.
const DefaultShutdownTimeout = 30 * time.Second

// initialConfigSyncTimeout bounds the one fetch before the scheduler starts.
const initialConfigSyncTimeout = 10 * time.Second

// Default drift debounce settings. A change must persist across two observations and for five
// minutes before it is announced. The window is deliberately at least one drift cadence, so a
// single flapping sample cannot open an alert.
const (
	DefaultDriftWindow    = 5 * time.Minute
	DefaultDriftThreshold = 2
)

// defaultMaxOutboxItems bounds the buffer row count in addition to its byte budget.
//
// Many tiny rows cost more than their payloads, so a byte budget alone is not a
// sufficient bound on a long partition.
const defaultMaxOutboxItems = 10000

// Options configure a Runtime.
type Options struct {
	// DataDir holds the local SQLite database. It is required.
	DataDir string
	// Logger receives structured output. It is required.
	Logger *slog.Logger
	// Host supplies the typed capability adapters. A zero Host means every
	// capability is unavailable, which is normal on a host that provides none.
	Host adapters.Host
	// SystemdScope is the registered unit-name scope for the systemd inventory (#18).
	// An empty scope disables the collector: an unbounded "every unit on this host" read is
	// deliberately not expressible, so a missing registration collects nothing.
	SystemdScope adapters.UnitScope
	// DriftFiles are the operator-registered files whose configuration is fingerprinted (#22).
	// Empty disables file collection; Docker, systemd and the Agent's own configuration are
	// still fingerprinted when their adapters exist.
	DriftFiles []files.Registration
	// DriftWindow and DriftThreshold are the unplanned-change debounce controls. Zero uses the
	// documented defaults.
	DriftWindow    time.Duration
	DriftThreshold int
	// DriftMaxDiffLines and DriftMaxDiffBytes bound one content diff. Zero uses the package
	// defaults.
	DriftMaxDiffLines int
	DriftMaxDiffBytes int
	// PackageLimit caps one package-update detection cycle (#24). Zero uses the collector
	// default; the adapter applies its own registered bound as well.
	PackageLimit int
	// Uploader delivers telemetry to the Control Plane. It is optional: an Agent that is
	// not enrolled (#9) or has no signed transport yet (#30) starts with telemetry
	// disabled instead of inventing an unauthenticated channel. When it is set, telemetry
	// is enabled only after a stored Agent identity is found.
	Uploader telemetry.Uploader
	// Fetcher fetches the effective configuration revision. It is optional for the
	// same reason as Uploader: without an enrolled identity and a signed transport the Agent
	// keeps the documented defaults. It is separate from Uploader so a test can exercise
	// policy sync without enabling telemetry delivery.
	Fetcher config.Fetcher
	// LogClient claims and reports on-demand log work. It is optional: without an enrolled
	// identity and a signed transport the log poller stays idle instead of inventing an
	// unauthenticated channel.
	LogClient agentlogs.Client
	// ServerURL is the Control Plane origin. When empty, the URL stored by `enroll` is used.
	// It exists so a service unit can point an already-enrolled Agent at a renamed endpoint
	// without rewriting local state.
	ServerURL string
	// AllowInsecureHTTP permits the loopback plain-HTTP transport used by the integration
	// harness. Production Agents stay on HTTPS; the client still refuses a non-loopback
	// plain-HTTP URL.
	AllowInsecureHTTP bool
	// TLSMode selects strict or fallback post-quantum TLS policy. Empty uses the documented
	// default. Certificate verification is never configurable.
	TLSMode string
	// Rotation enables automatic Agent key rotation when its Client is set. The runtime fills
	// the identity identifiers from durable state when it builds the signed transport.
	Rotation *RotationOptions
	// TaskClient is the signed Agent transport the task polling loop claims through. An
	// explicitly supplied client takes precedence and enables polling on its own. Without
	// one, the runtime builds the client from the stored enrollment identity and key only
	// when TaskPolling opts in (#169). An Agent with no signed transport cannot claim work,
	// and must not pretend it is idle on purpose.
	TaskClient telemetry.TaskClient
	// TaskPolling opts the standalone Agent in to claiming work through the signed client
	// the runtime builds from the stored enrollment identity and key (#169). It is off by
	// default so production polling stays disabled until #291's per-write confirmation is
	// deployed; an explicitly supplied TaskClient does not require it.
	TaskPolling bool
	// ObservationClient is the signed Agent transport for bounded read-only observations.
	// It is independent of task mutation and only enabled when explicitly supplied or built
	// alongside opted-in task polling.
	ObservationClient telemetry.ObservationClient
	// TaskExecutor runs claimed work. Without an executor the loop claims nothing, because an
	// Agent that takes a lease on work it cannot perform strands it until the lease expires.
	TaskExecutor TaskExecutor
	// DockerLifecycle is the fixed container mutation adapter. When it and Host.Docker are set,
	// the runtime builds the controlled-operation executor.
	DockerLifecycle adapters.ContainerLifecycle
	// SystemdLifecycle is the fixed systemd mutation adapter. When it and Host.Systemd are set,
	// the runtime builds the controlled-operation executor.
	SystemdLifecycle adapters.UnitLifecycle
	// SystemdDropin is the protected drop-in adapter. It is required for the drop-in operation;
	// an Agent without it does not advertise the full systemd management capability.
	SystemdDropin adapters.UnitDropin
	// DeniedOperationContainers and DeniedOperationUnits extend the default protected-target
	// lists for lifecycle operations. The defaults cannot be removed.
	DeniedOperationContainers []string
	DeniedOperationUnits      []string
	// OperationStepTimeout bounds one lifecycle host call. Zero uses the executor default.
	OperationStepTimeout time.Duration
	// PrivilegedHelper delegates lifecycle mutations to the restricted privileged helper
	// (#52). Nil keeps every mutation in this process, which is the pre-#52 behaviour.
	PrivilegedHelper *PrivilegedHelperOptions
	// PackageUpgrades enables the fixed apt/dnf upgrade executor. Detection is independent and
	// stays read-only; this flag is the process's authorization to apply an approved batch.
	PackageUpgrades bool
	// PackageUpgradeBatchSize bounds one package-manager invocation. Zero uses 10.
	PackageUpgradeBatchSize int
	// PackageUpgradeStepTimeout bounds one upgrade command. Zero uses 10m.
	PackageUpgradeStepTimeout time.Duration
	// PackageUpgradeHealthTimeout bounds one post-upgrade probe. Zero uses 30s.
	PackageUpgradeHealthTimeout time.Duration
	// PackageUpgradeMinDiskFreeBytes is the preflight free-space floor. Zero uses 512 MiB.
	PackageUpgradeMinDiskFreeBytes uint64
	// PackageUpgradeNetworkProbe checks the Control Plane path for the post-upgrade health
	// report. Nil builds a TCP probe from ServerURL when one is known.
	PackageUpgradeNetworkProbe func(context.Context) error
	// TaskPollWaitSeconds is the long-poll hint sent with each claim (0..60). Zero uses 25, the
	// contract default.
	TaskPollWaitSeconds int64
	// Now is the clock. A nil function uses the system clock.
	Now func() time.Time
	// ShutdownTimeout bounds the ordered shutdown. Zero uses DefaultShutdownTimeout.
	ShutdownTimeout time.Duration
}

// Runtime is one running Agent.
type Runtime struct {
	logger           *slog.Logger
	dataDir          string
	db               *state.DB
	outbox           *state.Outbox
	store            *config.Store
	runner           *scheduler.Runner
	health           *health.Tracker
	host             adapters.Host
	telemetryManager *telemetry.Manager
	configSyncer     *config.Syncer
	logPoller        *agentlogs.Poller
	rotation         *RotationOptions
	timeout          time.Duration
	now              func() time.Time
	taskLoop         *TaskLoop
	observationLoop  *ObservationLoop
	helperStatus     HelperStatus

	shutdownOnce sync.Once
	shutdownErr  error
}

// New prepares a runtime without starting any loop.
//
// Preparation is where a broken local database is reported, because that is the one
// failure the Agent cannot work around: without durable local state it cannot
// honour "persist before acknowledging". A missing accepted revision is not a
// failure; it means the Agent starts on the documented defaults and keeps working
// offline.
func New(ctx context.Context, options Options) (*Runtime, error) {
	if options.DataDir == "" {
		return nil, errors.New("agent data directory is required")
	}
	if options.Logger == nil {
		return nil, errors.New("agent logger is required")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.ShutdownTimeout <= 0 {
		options.ShutdownTimeout = DefaultShutdownTimeout
	}
	if options.PrivilegedHelper != nil {
		if err := options.PrivilegedHelper.Validate(); err != nil {
			return nil, err
		}
		// Required mode means the Agent has no privileged path of its own. Building its own
		// lifecycle adapters as well is a contradiction, and resolving it in favour of the local
		// adapters is exactly the silent downgrade the mode exists to prevent. The rule lives in
		// the constructor so every embedding caller gets it, not only the CLI.
		if options.PrivilegedHelper.Mode == PrivilegedHelperModeRequired &&
			(options.DockerLifecycle != nil || options.SystemdLifecycle != nil || options.SystemdDropin != nil) {
			return nil, errors.New(
				"the restricted privileged helper is required, but the agent was configured with its own " +
					"lifecycle adapters; remove them or use preferred mode")
		}
	}
	if options.Rotation != nil {
		if options.Rotation.Interval <= 0 {
			options.Rotation.Interval = DefaultRotationInterval
		}
		if options.Rotation.Overlap <= 0 {
			options.Rotation.Overlap = identity.DefaultKeyOverlap
		}
		if options.Rotation.Overlap > identity.MaxKeyOverlap {
			return nil, fmt.Errorf("agent key overlap exceeds %v", identity.MaxKeyOverlap)
		}
	}

	db, err := state.Open(ctx, options.DataDir)
	if err != nil {
		return nil, fmt.Errorf("open agent local state: %w", err)
	}

	options, err = withStoredTransport(ctx, options, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if options.Rotation != nil && options.Rotation.Client != nil &&
		(options.Rotation.AgentID == "" || options.Rotation.NodeID == "") {
		stored, loadErr := state.NewIdentityStore(db).Load(ctx)
		if loadErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("load agent identity for key rotation: %w", loadErr)
		}
		options.Rotation.AgentID = stored.AgentIdentityID
		options.Rotation.NodeID = stored.NodeID
	}

	tracker := health.NewTracker(buildinfo.Current().Version, options.Now())
	tracker.SetDatabase(contract.HealthStateOk, "opened")

	configStore, err := config.NewStore(ctx, state.NewRevisionStore(db), options.Now())
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("load accepted configuration: %w", err)
	}

	active := configStore.Active()
	if loadErr := configStore.LastError(); loadErr != nil {
		// A stored revision that cannot be used is reported, and the documented
		// defaults stay active. Refusing to start would turn one bad row into an
		// outage the Agent cannot repair from the server.
		options.Logger.Warn("accepted configuration revision was not usable; using defaults",
			slog.String("error", loadErr.Error()))
		tracker.SetConfig(contract.HealthStateDegraded, "stored_revision_rejected")
	} else {
		tracker.SetConfig(contract.HealthStateOk, "revision="+strconv.FormatInt(active.Revision, 10))
	}

	outbox, err := state.NewOutbox(db, state.OutboxOptions{
		MaxBytes:  active.Limits.OfflineBufferMaxBytes,
		MaxItems:  defaultMaxOutboxItems,
		Retention: active.Limits.OfflineBufferRetention,
		Now:       options.Now,
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open offline buffer: %w", err)
	}
	tracker.SetOutbox(contract.HealthStateOk, "open")

	manager, err := newTelemetryManager(ctx, options, db, configStore, outbox)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	var configSyncer *config.Syncer
	if options.Fetcher != nil {
		configSyncer, err = config.NewSyncer(configStore, options.Fetcher, options.Now)
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("build configuration sync: %w", err)
		}
	} else {
		options.Logger.Debug("configuration sync disabled: no control-plane transport configured")
	}

	var logPoller *agentlogs.Poller
	if options.Host.LogSource != nil && options.LogClient != nil {
		logPoller, err = agentlogs.NewPoller(agentlogs.PollerConfig{
			Client: options.LogClient,
			Source: options.Host.LogSource,
			MaxLines: func() int {
				return configStore.Active().Limits.MaxLogLinesPerRequest
			},
			Enabled: func() bool {
				active := configStore.Active()
				return active.HasCapability(generated.AgentCapabilityKindLogQuery) ||
					active.HasCapability(generated.AgentCapabilityKindLogStream)
			},
			Logger: options.Logger,
		})
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("build log poller: %w", err)
		}
	}

	taskLoop, helperStatus, err := buildTaskLoop(ctx, options, db, configStore.Active, tracker)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	observationLoop, err := buildObservationLoop(ctx, options, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	// Report the first missing prerequisite. Task polling is optional, so a disabled
	// component does not change process liveness or database/config readiness.
	switch {
	case options.TaskClient == nil && !options.TaskPolling:
		tracker.SetCapability(config.LoopTaskPoll, contract.HealthStateUnavailable, "disabled_polling_off")
	case options.TaskClient == nil:
		tracker.SetCapability(config.LoopTaskPoll, contract.HealthStateUnavailable, "disabled_no_transport")
	case taskLoop == nil:
		tracker.SetCapability(config.LoopTaskPoll, contract.HealthStateUnavailable, "disabled_no_identity")
	case !taskLoop.Enabled():
		tracker.SetCapability(config.LoopTaskPoll, contract.HealthStateUnavailable, "disabled_no_executor")
	default:
		tracker.SetCapability(config.LoopTaskPoll, contract.HealthStateOk, "enabled")
	}

	runtime := &Runtime{
		logger:           options.Logger,
		dataDir:          options.DataDir,
		db:               db,
		outbox:           outbox,
		store:            configStore,
		health:           tracker,
		host:             options.Host,
		telemetryManager: manager,
		configSyncer:     configSyncer,
		logPoller:        logPoller,
		rotation:         options.Rotation,
		timeout:          options.ShutdownTimeout,
		now:              options.Now,
		taskLoop:         taskLoop,
		observationLoop:  observationLoop,
		helperStatus:     helperStatus,
	}

	runner, err := scheduler.NewRunner(scheduler.Options{
		Config: configStore,
		Logger: options.Logger,
		Clock:  clockFunc{now: options.Now},
		OnLoopError: func(loop string, loopErr error) {
			options.Logger.Warn("scheduler loop error",
				slog.String("loop", loop),
				slog.String("error", loopErr.Error()))
		},
	}, buildSpecs(runtime))
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("build scheduler: %w", err)
	}
	runtime.runner = runner
	if manager != nil {
		// A tier or backoff change must interrupt a pending wait, otherwise the first
		// severe upload could sit behind a 15-minute normal timer.
		manager.SetCadenceNotifier(runner.NotifyConfigChanged)
	}

	return runtime, nil
}

// CheckLocal validates startup state and transport settings without starting
// workers. Only the database needs closing. Runtime.Shutdown would attempt
// delivery of pending reports, possibly to a diagnostic server override.
func CheckLocal(ctx context.Context, options Options) (health.Report, error) {
	r, err := New(ctx, Options{
		DataDir:           options.DataDir,
		Logger:            options.Logger,
		ServerURL:         options.ServerURL,
		AllowInsecureHTTP: options.AllowInsecureHTTP,
		TLSMode:           options.TLSMode,
		TaskPolling:       options.TaskPolling,
	})
	if err != nil {
		return health.Report{}, err
	}
	report := r.Health()
	if err := r.db.Close(); err != nil {
		return health.Report{}, fmt.Errorf("close diagnostic database: %w", err)
	}
	return report, nil
}

// PrivilegedHelperStatus reports the restricted-helper decision taken at start-up (#52).
//
// It is the readable record behind the start-up log line: whether a helper was configured, which
// mode applied, whether the signed handshake succeeded, what it advertised, and whether the Agent
// fell back to its own adapters. Nothing here changes after construction: the decision is taken
// once, so a task never switches privilege source between two steps.
func (r *Runtime) PrivilegedHelperStatus() HelperStatus {
	return r.helperStatus
}

// Run starts the loops and blocks until ctx is cancelled, then shuts down in order.
//
// Shutdown order is the important part: loops stop first, so no producer can add
// work while the buffer is being flushed, and the database closes last, after the
// flush has finished.
func (r *Runtime) Run(ctx context.Context) error {
	r.syncInitialConfig(ctx)
	if err := r.runner.Start(ctx); err != nil {
		return fmt.Errorf("start scheduler: %w", err)
	}
	if r.logPoller != nil {
		r.logPoller.Start(ctx)
		r.logger.Info("log poller started")
	}
	r.logger.Info("agent runtime started",
		slog.Int("loops", len(r.runner.Loops())),
		slog.Int64("config_revision", r.store.Active().Revision))

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	return r.Shutdown(shutdownCtx)
}

// syncInitialConfig loads the current server policy before the loops start.
//
// Starting the loops first makes each cadence depend on a race: an upload loop that reads
// the local defaults before the first fetch waits the fallback interval, even though the
// server already has a policy. Fetching once, bounded, makes startup deterministic. A
// failure is logged and startup continues on the last accepted revision, because an Agent
// must still work while the Control Plane is unreachable.
func (r *Runtime) syncInitialConfig(ctx context.Context) {
	if r.configSyncer == nil {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, initialConfigSyncTimeout)
	defer cancel()
	if err := r.SyncConfig(syncCtx); err != nil {
		r.logger.Warn("initial configuration sync failed; starting with the last accepted revision",
			slog.String("error", err.Error()))
	}
}

// Shutdown stops the loops, flushes the buffer and closes local state.
//
// The flush is bounded by ctx. A shutdown that cannot finish in time reports the error
// instead of blocking a systemd stop indefinitely; buffered rows are durable, so the next
// start resumes from them.
//
// Shutdown is safe to call twice. A second call must not report a closed-database error:
// systemd and a signal handler can both reach it, and a spurious failure would be recorded
// as a crash that never happened. Only the first call performs the work.
func (r *Runtime) Shutdown(ctx context.Context) error {
	r.shutdownOnce.Do(func() {
		if r.logPoller != nil {
			r.logPoller.Stop()
		}
		stopErr := r.runner.Stop()
		flushErr := r.flush(ctx)
		closeErr := r.db.Close()
		r.shutdownErr = errors.Join(stopErr, flushErr, closeErr)
	})
	return r.shutdownErr
}

// flush makes durable state consistent before exit.
//
// It evicts rows past the retention window and records buffer occupancy. It never
// deletes an unacknowledged row: an item leaves the buffer only after a server
// acknowledgement, otherwise shutdown would silently drop the data the buffer
// exists to protect.
func (r *Runtime) flush(ctx context.Context) error {
	active := r.store.Active()
	if r.telemetryManager != nil {
		// Drain buffered metrics into the durable outbox and attempt delivery. If the
		// Control Plane is unreachable the rows stay buffered, which is the whole point of
		// flushing before the database closes.
		if err := r.telemetryManager.Flush(ctx); err != nil {
			r.logger.Warn("telemetry flush did not complete",
				slog.String("error", err.Error()))
		}
	}
	if _, err := r.outbox.EvictExpired(ctx, r.now(), active.Limits.OfflineBufferRetention); err != nil {
		return fmt.Errorf("flush offline buffer: %w", err)
	}
	stats, err := r.outbox.Stats(ctx)
	if err != nil {
		return fmt.Errorf("flush offline buffer: %w", err)
	}
	r.logger.Info("offline buffer flushed",
		slog.Int64("bytes", stats.Bytes),
		slog.Int("items", stats.Items))
	return nil
}

// Health reports the runtime's health.
func (r *Runtime) Health() health.Report {
	return r.health.Readiness()
}

// Liveness reports process health, ignoring dependencies.
func (r *Runtime) Liveness() health.Report {
	return r.health.Liveness()
}

// Config returns the configuration store, so a caller can read the accepted revision.
func (r *Runtime) Config() *config.Store { return r.store }

// SyncConfig fetches the effective configuration and applies it without a restart.
//
// It is the shared path of the periodic sync loop and the immediate sync triggered by a
// heartbeat acknowledgement. A fetch, validation or persistence failure leaves the accepted
// revision untouched and is reported through health; a successful apply wakes every loop so
// the new cadence is read before the next run.
func (r *Runtime) SyncConfig(ctx context.Context) error {
	if r.configSyncer == nil {
		return nil
	}
	result, err := r.configSyncer.Sync(ctx)
	if err != nil {
		r.health.SetConfig(contract.HealthStateDegraded, "config_sync_failed")
		return err
	}
	active := r.store.Active()
	if result.Applied {
		r.health.SetConfig(contract.HealthStateOk, revisionDetail(active))
		r.runner.NotifyConfigChanged()
		r.logger.Info("agent configuration applied",
			slog.Int64("revision", result.Revision),
			slog.Int64("heartbeat_interval_seconds", int64(active.HeartbeatInterval/time.Second)),
			slog.Int64("collection_interval_seconds", int64(active.CollectionInterval/time.Second)),
			slog.Int64("upload_interval_seconds", int64(active.UploadInterval/time.Second)))
		return nil
	}
	r.health.SetConfig(contract.HealthStateOk, revisionDetail(active))
	return nil
}

// ApplyRevision accepts a new configuration revision and wakes the loops.
//
// This is the single entry point a future configuration poll (#11) calls. The store
// validates and persists first, and only a successful apply interrupts the pending
// waits, so a rejected revision leaves every loop on its current cadence.
func (r *Runtime) ApplyRevision(ctx context.Context, revision config.Revision, now time.Time) error {
	if err := r.store.Apply(ctx, revision, now); err != nil {
		return err
	}
	active := r.store.Active()
	r.health.SetConfig(contract.HealthStateOk, "revision="+strconv.FormatInt(active.Revision, 10))
	r.runner.NotifyConfigChanged()
	return nil
}

// withStoredTransport builds the signed telemetry, configuration and task transport from the
// identity and key that `fleetops-agent enroll` stored locally.
//
// A missing identity is normal before enrollment: the Agent still starts, reports local
// health and keeps the documented defaults. An enrolled identity without a usable key or
// server URL is a broken install, so it fails at startup instead of silently running with
// telemetry disabled while an operator believes the Agent is reporting.
func withStoredTransport(ctx context.Context, options Options, db *state.DB) (Options, error) {
	if options.Uploader != nil && options.Fetcher != nil &&
		(!options.TaskPolling || (options.TaskClient != nil && options.ObservationClient != nil)) {
		return options, nil
	}
	stored, err := state.NewIdentityStore(db).Load(ctx)
	if err != nil {
		if errors.Is(err, state.ErrNoIdentity) {
			return options, nil
		}
		return options, fmt.Errorf("load agent identity for transport: %w", err)
	}
	server := strings.TrimSpace(options.ServerURL)
	if server == "" {
		server = strings.TrimSpace(stored.ServerURL)
	}
	if server == "" {
		// A test or an embedding caller may inject one transport without a server URL. A
		// fully synthetic enrolled identity is not proof that a real install is broken, so
		// only the no-transport case fails closed.
		if options.Uploader == nil && options.Fetcher == nil {
			return options, errors.New("agent is enrolled but no control plane URL is configured; pass -server")
		}
		return options, nil
	}
	// Keep the resolved origin on the returned options. The post-upgrade health probe uses it
	// as a read-only reachability check; it is not a second signed transport.
	options.ServerURL = server
	keyStore := identity.NewFileStore(options.DataDir)
	if _, err := keyStore.Load(); err != nil {
		return options, fmt.Errorf("load agent identity key for transport: %w", err)
	}
	client, err := telemetry.NewHTTPClient(telemetry.HTTPConfig{
		BaseURL: server,
		Signer: telemetry.KeySigner{
			AgentID:  stored.AgentIdentityID,
			Provider: keyStore.Load,
			Now:      options.Now,
		},
		TLSMode:           options.TLSMode,
		AllowInsecureHTTP: options.AllowInsecureHTTP,
	})
	if err != nil {
		return options, fmt.Errorf("build agent telemetry transport: %w", err)
	}
	if options.Uploader == nil {
		options.Uploader = client
	}
	if options.Fetcher == nil {
		options.Fetcher = client
	}
	if options.LogClient == nil {
		options.LogClient = client
	}
	if options.TaskClient == nil && options.TaskPolling {
		// The task loop uses the same signed client as telemetry: the enrolled identity and
		// disk key are the only credential a standalone Agent has. The explicit opt-in keeps
		// production polling off until #291's per-write confirmation is deployed (#169).
		options.TaskClient = client
	}
	if options.ObservationClient == nil && options.TaskPolling {
		options.ObservationClient = client
	}
	if options.Rotation == nil {
		options.Rotation = &RotationOptions{
			Client:  client,
			AgentID: stored.AgentIdentityID,
			NodeID:  stored.NodeID,
		}
	}
	return options, nil
}

// newTelemetryManager enables telemetry only when both a transport and an enrolled
// identity exist.
//
// A missing identity is normal before #9: the Agent still runs and reports local health,
// but it must not fabricate a sender id. A corrupt identity row is different: it is durable
// state that cannot be repaired locally, so construction fails rather than hiding it.
func newTelemetryManager(ctx context.Context, options Options, db *state.DB,
	store *config.Store, outbox *state.Outbox) (*telemetry.Manager, error) {
	if options.Uploader == nil {
		options.Logger.Info("telemetry disabled: no delivery transport configured")
		return nil, nil
	}
	identity, err := state.NewIdentityStore(db).Load(ctx)
	if err != nil {
		if errors.Is(err, state.ErrNoIdentity) {
			options.Logger.Info("telemetry disabled: agent is not enrolled")
			return nil, nil
		}
		return nil, fmt.Errorf("load agent identity for telemetry: %w", err)
	}
	// The discovery decisions live in the Agent's own database. They are loaded here so the
	// first snapshot after a restart reports the state a human already decided, and the same
	// store receives the decisions delivered with each inventory acknowledgement.
	projectStates, err := state.NewDiscoveryStates(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("load discovery project states: %w", err)
	}
	driftStore, err := state.NewDriftStore(db)
	if err != nil {
		return nil, fmt.Errorf("open drift baseline store: %w", err)
	}
	watchtowerObserverSettings, err := buildWatchtowerSettings(options, db)
	if err != nil {
		return nil, err
	}
	var driftFiles *files.Collector
	if len(options.DriftFiles) > 0 {
		driftFiles, err = files.New(files.Config{
			Registrations: options.DriftFiles,
		})
		if err != nil {
			return nil, fmt.Errorf("build registered-file collector: %w", err)
		}
	}
	driftWindow := options.DriftWindow
	if driftWindow <= 0 {
		driftWindow = DefaultDriftWindow
	}
	driftThreshold := options.DriftThreshold
	if driftThreshold <= 0 {
		driftThreshold = DefaultDriftThreshold
	}
	manager, err := telemetry.NewManager(telemetry.Config{
		AgentID:          identity.AgentIdentityID,
		NodeID:           identity.NodeID,
		AgentVersion:     buildinfo.Current().Version,
		Store:            store,
		Outbox:           outbox,
		Uploader:         options.Uploader,
		Metrics:          options.Host.Metrics,
		OS:               options.Host.OS,
		Docker:           dockerDiscoveryFor(options.Host.Docker),
		Systemd:          systemdCollector(options, identity.NodeID),
		Packages:         packageCollector(options),
		Watchtower:       watchtowerObserverSettings,
		Projects:         projectStates,
		ProjectDecisions: projectStates,
		Drift: &telemetry.DriftSettings{
			Store:        driftStore,
			Files:        driftFiles,
			Window:       driftWindow,
			Threshold:    driftThreshold,
			MaxDiffLines: options.DriftMaxDiffLines,
			MaxDiffBytes: options.DriftMaxDiffBytes,
		},
		Now:    options.Now,
		Logger: options.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("build telemetry manager: %w", err)
	}
	return manager, nil
}

// dockerDiscoveryFor adapts the typed Docker adapter into the inventory discovery input.
//
// A nil adapter stays nil: an Agent with no Docker capability at all is different from a
// host where Docker is absent, and only the second one reports an availability state. The
// adapter itself is already read-only, so wrapping it adds no operation the interface does
// not have.
func dockerDiscoveryFor(runtime adapters.DockerRuntime) telemetry.DockerDiscovery {
	if runtime == nil {
		return nil
	}
	return dockerRuntimeDiscovery{runtime: runtime}
}

// dockerRuntimeDiscovery is the adapter between the typed Docker interface and discovery.
type dockerRuntimeDiscovery struct {
	runtime adapters.DockerRuntime
}

// Discover implements telemetry.DockerDiscovery.
func (d dockerRuntimeDiscovery) Discover(ctx context.Context) ([]adapters.ContainerState, error) {
	return d.runtime.ListContainers(ctx)
}

// Capability implements telemetry.DockerDiscovery.
func (d dockerRuntimeDiscovery) Capability(ctx context.Context) adapters.DockerCapability {
	return d.runtime.Capability(ctx)
}

// systemdCollector builds the systemd inventory collector for the registered scope.
//
// It returns nil when either the host adapter or the registration is missing, which the
// manager reports as an unavailable capability rather than as an empty unit list. A
// construction failure is also reported as nil and logged: an unusable unit pattern is an
// operator mistake in one collector, and it must not stop the heartbeat, the metrics or the
// inventory of the platform itself.
func systemdCollector(options Options, nodeID domain.NodeID) *collector.SystemdCollector {
	if options.Host.Systemd == nil || len(options.SystemdScope.Patterns) == 0 {
		return nil
	}
	built, err := collector.NewSystemdCollector(collector.SystemdConfig{
		Units: options.Host.Systemd,
		Scope: options.SystemdScope,
		Now:   options.Now,
	})
	if err != nil {
		options.Logger.Warn("systemd inventory disabled: unusable unit scope",
			slog.String("error", err.Error()),
			slog.String("node_id", nodeID))
		return nil
	}
	return built
}

// packageCollector builds the package-update collector.
//
// A nil host adapter disables the collector and the manager reports the capability as absent;
// a construction failure is logged and also disables it, because one collector's unusable
// configuration must not stop the heartbeat, metrics or inventory.
func packageCollector(options Options) *collector.PackageCollector {
	if options.Host.Packages == nil {
		return nil
	}
	built, err := collector.NewPackageCollector(collector.PackageConfig{
		Updates: options.Host.Packages,
		Limit:   options.PackageLimit,
		Now:     options.Now,
	})
	if err != nil {
		options.Logger.Warn("package update detection disabled", slog.String("error", err.Error()))
		return nil
	}
	return built
}

// watchtowerSettings builds the read-only Watchtower observer (#23).
//
// A missing Docker adapter or log source leaves observation unconfigured: the collector entry is
// then omitted, which claims nothing about the host. A configured observer reports "Docker is
// absent" and "no Watchtower runs here" as distinct states. The local store keeps the before
// digest and the alert deduplication across a restart.
func buildWatchtowerSettings(options Options, db *state.DB) (*telemetry.WatchtowerSettings, error) {
	if options.Host.Docker == nil || options.Host.LogSource == nil {
		return nil, nil
	}
	observer, err := agentwatchtower.New(agentwatchtower.Config{
		Docker: options.Host.Docker,
		Logs:   options.Host.LogSource,
		Now:    options.Now,
	})
	if err != nil {
		options.Logger.Warn("watchtower observation disabled", slog.String("error", err.Error()))
		return nil, nil
	}
	store, err := state.NewWatchtowerStore(db)
	if err != nil {
		return nil, fmt.Errorf("open watchtower state store: %w", err)
	}
	return &telemetry.WatchtowerSettings{Observer: observer, Store: store}, nil
}

// clockFunc adapts a Now function into the scheduler's Clock.
type clockFunc struct {
	now func() time.Time
}

// Now implements scheduler.Clock.
func (c clockFunc) Now() time.Time { return c.now() }

// After implements scheduler.Clock.
func (c clockFunc) After(ctx context.Context, d time.Duration) <-chan time.Time {
	return realAfter(ctx, d)
}
