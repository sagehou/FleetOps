// Command fleetops-controlplane is the FleetOps Control Plane entrypoint.
//
// It parses flags, opens the SQLite store, starts the missing-heartbeat sweep, mints the first-run
// setup token when the instance is empty, and serves the REST adapter plus the built Web
// application. Authentication decisions live in internal/app and internal/controlplane/authsvc;
// this file is wiring only.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/controlplane/nodes"
	"github.com/sagehou/FleetOps/internal/controlplane/notify"
	"github.com/sagehou/FleetOps/internal/controlplane/policy"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/logging"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const serviceName = "fleetops-controlplane"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		// Structured failure output goes to stderr so it can be collected by the
		// service manager without being mixed with normal command output.
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("controlplane exited with error", slog.String("service", serviceName), slog.Any("error", err))
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(stdout)
	showVersion := fs.Bool("version", false, "print build information as JSON and exit")
	logFormat := fs.String("log-format", logging.FormatJSON, "structured log format: json or text")
	lang := fs.String("lang", "auto", "language for human-readable output: auto, en-US or zh-CN")
	versionFormat := fs.String("version-format", i18n.FormatJSON, "version report format: json or human")
	listen := fs.String("listen", ":8080", "HTTP listen address")
	dataDir := fs.String("data-dir", "/var/lib/fleetops", "data directory for the database, backups and setup token")
	webDir := fs.String("web-dir", "", "built Web application directory (default: ./web/dist when present)")
	publicOrigin := fs.String("public-origin", "", "browser-visible origin; set it behind a reverse proxy so session binding is stable")
	secureCookies := fs.Bool("secure-cookies", true, "set Secure on cookies; disable only for plain-HTTP development")
	regenerateToken := fs.Bool("regenerate-setup-token", false, "issue a fresh local setup token and exit")
	sessionIdle := fs.Duration("session-idle", 0, "global idle session lifetime (default 30m)")
	sessionAbsolute := fs.Duration("session-absolute", 0, "global absolute session lifetime (default 12h)")
	livenessInterval := fs.Duration("liveness-interval", time.Minute, "cadence of the missing-heartbeat sweep")
	heartbeatHint := fs.Duration("heartbeat-hint", 5*time.Minute, "heartbeat cadence returned to every Agent (15s-1h)")
	gotifyURL := fs.String("gotify-url", "", "optional Gotify base URL for event notifications")
	gotifyTokenFile := fs.String("gotify-token-file", "", "file holding the Gotify application token (mode 0600)")
	allowInsecureGotify := fs.Bool("allow-insecure-gotify", false, "allow a loopback plain-HTTP Gotify URL (integration harness only)")
	notificationInterval := fs.Duration("notification-interval", 30*time.Second, "cadence of the notification delivery pass")
	mcpMaxBodyBytes := fs.Int64("mcp-max-body-bytes", 1<<20, "maximum MCP request body size in bytes")
	mcpAllowedOrigins := fs.String("mcp-allowed-origins", "", "comma-separated additional browser origins accepted by the MCP endpoint")
	mcpAllowedHosts := fs.String("mcp-allowed-hosts", "", "comma-separated Host values accepted by the MCP endpoint (IP literals and localhost are accepted by default)")
	mcpListenKeepAlive := fs.Duration("mcp-listen-keepalive", 30*time.Second, "interval between MCP subscription stream keep-alive comments")
	mcpListenIdle := fs.Duration("mcp-listen-idle", 30*time.Minute, "idle timeout of an MCP subscription stream")
	mcpListenMaxLifetime := fs.Duration("mcp-listen-max-lifetime", time.Hour, "maximum lifetime of an MCP subscription stream")
	mcpListenMaxStreams := fs.Int("mcp-listen-max-streams", 128, "maximum concurrent MCP subscription streams")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if err := i18n.ValidateVersionFormat(*versionFormat); err != nil {
		return err
	}
	// Resolve once, before either output path: a mistyped `--lang` must fail even when the caller
	// asked for the machine-readable report, so the typo is never silently ignored.
	locale, err := i18n.ResolveLocale(*lang, os.Getenv, nil)
	if err != nil {
		return err
	}

	if *showVersion {
		if *versionFormat == i18n.FormatHuman {
			return i18n.WriteHumanVersion(stdout, locale)
		}
		// Machine-readable output stays byte-stable in every language: no locale reaches it, so
		// deploy scripts and release tooling can keep parsing the same field names.
		if err := i18n.WriteJSON(stdout, buildinfo.Current()); err != nil {
			return fmt.Errorf("write build information: %w", err)
		}
		return nil
	}

	handler, err := logging.NewHandler(*logFormat, stdout)
	if err != nil {
		return err
	}
	logger := slog.New(handler).With(slog.String("service", serviceName))

	sessionPolicy := domain.DefaultSessionPolicy()
	if *sessionIdle > 0 {
		sessionPolicy.Idle = *sessionIdle
	}
	if *sessionAbsolute > 0 {
		sessionPolicy.Absolute = *sessionAbsolute
	}
	if err := sessionPolicy.Validate(); err != nil {
		return fmt.Errorf("session policy: %w", err)
	}
	if *livenessInterval <= 0 {
		return fmt.Errorf("liveness interval must be positive, got %s", *livenessInterval)
	}
	if *heartbeatHint < 15*time.Second || *heartbeatHint > time.Hour {
		return fmt.Errorf("heartbeat hint is outside [15s, 1h]: %s", *heartbeatHint)
	}
	if *notificationInterval <= 0 {
		return fmt.Errorf("notification interval must be positive, got %s", *notificationInterval)
	}
	if *dataDir == "" {
		return errors.New("data directory is required")
	}
	if *mcpMaxBodyBytes <= 0 {
		return fmt.Errorf("MCP maximum body size must be positive, got %d", *mcpMaxBodyBytes)
	}
	if *mcpListenKeepAlive <= 0 || *mcpListenIdle <= 0 || *mcpListenMaxLifetime <= 0 || *mcpListenMaxStreams <= 0 {
		return errors.New("MCP listen keep-alive, idle, maximum lifetime and maximum streams must all be positive")
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(*dataDir, "fleetops.db"),
		BackupDirectory:  filepath.Join(*dataDir, "backups"),
		RestoreWorkspace: filepath.Join(*dataDir, "restore"),
	})
	if err != nil {
		return fmt.Errorf("open control plane database: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			logger.Error("database close failed", "error", closeErr)
		}
	}()
	migration, err := store.Migrate(ctx)
	if err != nil {
		return fmt.Errorf("migrate control plane database: %w", err)
	}
	logger.Info("controlplane starting",
		slog.Any("build", buildinfo.Current()),
		slog.String("schema_from", fmt.Sprintf("%d", migration.From)),
		slog.String("schema_to", fmt.Sprintf("%d", migration.To)),
		slog.Duration("liveness_interval", *livenessInterval))

	// Policy resolution runs before telemetry construction because heartbeat acknowledgements
	// carry the current configuration revision. The Agent uses that token to fetch an updated
	// policy immediately instead of waiting for the periodic sync.
	policyService, err := policy.New(policy.Config{
		Repository: store.Policies(),
		Nodes:      store.Nodes(),
		Groups:     store.NodeGroups(),
		Agents:     store.Agents(),
		// The configuration snapshot and the heartbeat acknowledgement must speak the same
		// cadence. Using one flag keeps them from disagreeing after a restart.
		HeartbeatInterval: domain.Seconds(*heartbeatHint / time.Second),
		Logger:            logger,
	})
	if err != nil {
		return fmt.Errorf("build collection policy service: %w", err)
	}

	// The missing-heartbeat sweep owns one goroutine. It is stopped before the store closes: the
	// deferred Stop below runs first because the close was deferred earlier.
	heartbeats, err := telemetry.New(telemetry.Config{
		Repository:           store.Telemetry(),
		HeartbeatHintSeconds: domain.Seconds(*heartbeatHint / time.Second),
		ConfigRevisions:      policyService,
	})
	if err != nil {
		return fmt.Errorf("build telemetry service: %w", err)
	}
	sweeper, err := telemetry.NewSweeper(telemetry.SweeperConfig{
		Service:  heartbeats,
		Interval: *livenessInterval,
		Logger:   logger,
	})
	if err != nil {
		return fmt.Errorf("build liveness sweep: %w", err)
	}
	if err := sweeper.Start(ctx); err != nil {
		return fmt.Errorf("start liveness sweep: %w", err)
	}
	defer sweeper.Stop()

	service, err := authsvc.New(store, authsvc.Config{SessionPolicy: sessionPolicy, Logger: logger})
	if err != nil {
		return fmt.Errorf("initialise authentication: %w", err)
	}
	state, err := service.SetupState(ctx)
	if err != nil {
		return fmt.Errorf("read instance state: %w", err)
	}
	if state.SetupRequired() {
		tokenPath, err := bootstrap.EnsureSetupToken(ctx, service, *dataDir, *regenerateToken)
		if err != nil {
			return fmt.Errorf("prepare setup token: %w", err)
		}
		logger.Info("setup required", "setup_token_file", tokenPath)
		if *regenerateToken {
			return nil
		}
	} else if *regenerateToken {
		return errors.New("setup is already complete; a setup token cannot be regenerated")
	}

	if *webDir == "" {
		if info, statErr := os.Stat("web/dist"); statErr == nil && info.IsDir() {
			*webDir = "web/dist"
		}
	}
	nodeService, err := nodes.New(nodes.Config{Store: store, Logger: logger})
	if err != nil {
		return fmt.Errorf("build node service: %w", err)
	}
	agentService, err := agents.New(agents.Config{Store: store, Logger: logger})
	if err != nil {
		return fmt.Errorf("build agent enrollment service: %w", err)
	}
	mcpHandler, err := mcpapi.New(mcpapi.Config{
		Nodes:          nodeService,
		Sessions:       service,
		AgentAuth:      agentService,
		Info:           mcp.ServerInfo{Name: "fleetops", Version: buildinfo.Current().Version},
		PublicOrigin:   *publicOrigin,
		AllowedOrigins: splitList(*mcpAllowedOrigins),
		AllowedHosts:   splitList(*mcpAllowedHosts),
		MaxBodyBytes:   *mcpMaxBodyBytes,
		Listen: mcphttp.ListenConfig{
			KeepAlive:   *mcpListenKeepAlive,
			IdleTimeout: *mcpListenIdle,
			MaxLifetime: *mcpListenMaxLifetime,
			MaxStreams:  *mcpListenMaxStreams,
		},
		AgentStatus: func(ctx context.Context, agentID string) (bool, error) {
			identity, identityErr := store.Agents().GetAgentIdentity(ctx, agentID)
			if identityErr != nil {
				return false, identityErr
			}
			return identity.IsActive(), nil
		},
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("build MCP transport: %w", err)
	}
	var notificationService *notify.Service
	if *gotifyURL != "" {
		if *gotifyTokenFile == "" {
			return errors.New("gotify token file is required when gotify is configured")
		}
		sender, senderErr := notify.NewGotifySender(notify.GotifyConfig{
			BaseURL:           *gotifyURL,
			TokenFile:         *gotifyTokenFile,
			AllowInsecureHTTP: *allowInsecureGotify,
		})
		if senderErr != nil {
			return fmt.Errorf("build Gotify sender: %w", senderErr)
		}
		notificationService, err = notify.New(notify.Config{
			Repository: store.Notifications(),
			Sender:     sender,
		})
		if err != nil {
			return fmt.Errorf("build notification service: %w", err)
		}
		go runNotificationLoop(ctx, notificationService, *notificationInterval, logger)
		logger.Info("notification delivery enabled", slog.Duration("interval", *notificationInterval))
	} else {
		logger.Info("notification delivery disabled: no Gotify URL configured")
	}

	apiHandler, err := httpapi.New(service, service, service, httpapi.Config{
		PublicOrigin:  *publicOrigin,
		SecureCookies: *secureCookies,
		WebDir:        *webDir,
		// The frozen telemetry contract bounds one report at 1 MiB. A smaller generic
		// body cap would reject a valid metric batch before the service sees it.
		MaxBodyBytes: 1 << 20,
		Logger:       logger,
		Nodes:        nodeService,
		Agents:       agentService,
		AgentAuth:    agentService,
		Telemetry:    heartbeats,
		Heartbeat:    heartbeats,
		Policies:     policyService,
		AgentConfig:  policyService,
		MCP:          mcpHandler,
	})
	if err != nil {
		return fmt.Errorf("build HTTP adapter: %w", err)
	}

	server := &http.Server{
		Addr:              *listen,
		Handler:           apiHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ListenAndServe() }()
	logger.Info("controlplane listening", "address", *listen)

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve HTTP: %w", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown HTTP server: %w", err)
	}
	logger.Info("controlplane stopped", slog.String("reason", "signal received"))
	return nil
}

// splitList splits a comma-separated flag value, dropping empty entries.
func splitList(raw string) []string {
	var values []string
	for _, part := range strings.Split(raw, ",") {
		if value := strings.TrimSpace(part); value != "" {
			values = append(values, value)
		}
	}
	return values
}

// runNotificationLoop delivers queued event notifications until the process stops.
//
// A delivery failure is recorded on the queue row by the service and is deliberately not
// fatal: a notifier outage must not stop the Control Plane from accepting Agent reports.
func runNotificationLoop(ctx context.Context, service *notify.Service, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			result, err := service.Process(ctx, now.UTC())
			if err != nil {
				logger.Warn("notification pass failed", slog.String("error", err.Error()))
				continue
			}
			if result.Observed > 0 || result.Queued > 0 || result.Delivered > 0 {
				logger.Info("notification pass",
					slog.Int("scanned", result.Scanned),
					slog.Int("observed", result.Observed),
					slog.Int("queued", result.Queued),
					slog.Int("delivered", result.Delivered))
			}
		}
	}
}
