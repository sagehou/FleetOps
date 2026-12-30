// Command fleetops-controlplane is the FleetOps Control Plane entrypoint.
//
// It parses flags, opens the SQLite store, starts the missing-heartbeat sweep, mints the first-run
// setup token when the instance is empty, and serves the REST adapter plus the built Web
// application. Authentication decisions live in internal/app and internal/controlplane/authsvc;
// this file is wiring only.
package main

import (
	"context"
	"encoding/json"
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

	"github.com/sagehou/FleetOps/internal/app"
	auditcore "github.com/sagehou/FleetOps/internal/audit"
	"github.com/sagehou/FleetOps/internal/backup/restic"
	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/credentials"
	"github.com/sagehou/FleetOps/internal/controlplane/discovery"
	controldrift "github.com/sagehou/FleetOps/internal/controlplane/drift"
	controlevidence "github.com/sagehou/FleetOps/internal/controlplane/evidence"
	controlexport "github.com/sagehou/FleetOps/internal/controlplane/evidence/export"
	"github.com/sagehou/FleetOps/internal/controlplane/healthchecks"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	controllogs "github.com/sagehou/FleetOps/internal/controlplane/logs"
	"github.com/sagehou/FleetOps/internal/controlplane/maintenance"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpapi"
	controlmcpclientcfg "github.com/sagehou/FleetOps/internal/controlplane/mcpclientcfg"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpexport"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/controlplane/nodes"
	"github.com/sagehou/FleetOps/internal/controlplane/notify"
	operationService "github.com/sagehou/FleetOps/internal/controlplane/operations"
	controppackages "github.com/sagehou/FleetOps/internal/controlplane/packages"
	"github.com/sagehou/FleetOps/internal/controlplane/policy"
	"github.com/sagehou/FleetOps/internal/controlplane/ratelimit"
	"github.com/sagehou/FleetOps/internal/controlplane/resourcegraph"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	controlwatchtower "github.com/sagehou/FleetOps/internal/controlplane/watchtower"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/logging"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	controlskills "github.com/sagehou/FleetOps/internal/skills"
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
	skillsInstallRoot := fs.String("skills-install-root", "", "root directory for instance Skill versions (default: <data-dir>/skills)")
	skillsGitHubBaseURL := fs.String("skills-github-base-url", controlskills.DefaultGitHubBaseURL, "fixed raw-content base URL for Skill distribution")
	skillsGitHubSources := fs.String("skills-github-sources", "", "comma-separated trusted GitHub Skill sources in owner/repository@ref form")
	webDir := fs.String("web-dir", "", "built Web application directory (default: ./web/dist when present)")
	publicOrigin := fs.String("public-origin", "", "browser-visible origin; set it behind a reverse proxy so session binding is stable")
	secureCookies := fs.Bool("secure-cookies", true, "set Secure on cookies; disable only for plain-HTTP development")
	regenerateToken := fs.Bool("regenerate-setup-token", false, "issue a fresh local setup token and exit")
	sessionIdle := fs.Duration("session-idle", 0, "global idle session lifetime (default 30m)")
	sessionAbsolute := fs.Duration("session-absolute", 0, "global absolute session lifetime (default 12h)")
	livenessInterval := fs.Duration("liveness-interval", time.Minute, "cadence of the missing-heartbeat sweep")
	retentionRawSamples := fs.Duration("retention-raw-samples", 0, "raw metric sample retention (0 keeps forever)")
	retentionAggregates := fs.Duration("retention-aggregates", 0, "aggregated metric retention (0 keeps forever)")
	retentionHeartbeats := fs.Duration("retention-heartbeats", 0, "heartbeat ledger retention (0 keeps forever; current liveness is never deleted)")
	retentionEvents := fs.Duration("retention-events", 0, "event retention (0 keeps forever)")
	retentionTaskResults := fs.Duration("retention-task-results", 0, "finished task result retention (0 keeps forever; unfinished tasks are never touched)")
	retentionNotificationDeliveries := fs.Duration("retention-notification-deliveries", 0, "terminal notification delivery retention (0 keeps forever; pending deliveries are never touched)")
	retentionNotificationObservations := fs.Duration("retention-notification-observations", 7*24*time.Hour, "notification observation-marker retention; must cover the event lookback")
	retentionResourceHistory := fs.Duration("retention-resource-history", 0, "resource relationship history retention (0 keeps forever; current graph state is never touched)")
	retentionExportMetadata := fs.Duration("retention-export-metadata", 0, "export metadata retention intent (0 keeps forever; cleanup is owned by #47)")
	retentionDownloadRecords := fs.Duration("retention-download-records", 0, "download record retention intent (0 keeps forever; cleanup is owned by #47/#48)")
	retentionEvidenceArtifacts := fs.Duration("retention-evidence-artifacts", 0, "evidence artifact retention intent (0 keeps forever; cleanup and Legal Hold are owned by #46/#47/#49)")
	retentionBatchSize := fs.Int("retention-batch-size", maintenance.DefaultBatchSize, "rows one retention delete batch may remove")
	retentionMaxBatches := fs.Int("retention-max-batches", maintenance.DefaultMaxBatchesPerRun, "retention batches one sweep may run before returning")
	retentionInterval := fs.Duration("retention-interval", 5*time.Minute, "cadence of the maintenance retention sweep (0 disables scheduled retention)")
	backupInterval := fs.Duration("backup-interval", 24*time.Hour, "cadence of the verified Control Plane backup (0 disables scheduled backups)")
	backupRetain := fs.Int("backup-retain", maintenance.DefaultBackupRetain, "number of scheduled restore points to keep")
	backupVerifyRestore := fs.Bool("backup-verify-restore", true, "restore each snapshot into the isolated workspace and verify the migration ledger")
	writeFreezeFile := fs.String("write-freeze-file", "", "disaster-recovery write-freeze marker (default <data-dir>/disaster-recovery/write.freeze)")
	resticBackend := fs.String("restic-backend", "", "off-host restic backend: local, s3 or ssh (empty disables the off-host copy)")
	resticPasswordFile := fs.String("restic-password-file", "", "Secret file holding the restic repository password (required when restic is enabled)")
	resticBinary := fs.String("restic-binary", "restic", "restic executable name or absolute path")
	resticCacheDir := fs.String("restic-cache-dir", "", "restic cache directory (default: <data-dir>/cache/restic)")
	resticRestoreRoot := fs.String("restic-restore-root", "", "isolated restic restore-drill directory (default: <data-dir>/restore/restic)")
	resticLocalPath := fs.String("restic-local-path", "", "local restic repository directory")
	resticS3Endpoint := fs.String("restic-s3-endpoint", "", "S3-compatible endpoint URL")
	resticS3Bucket := fs.String("restic-s3-bucket", "", "S3 bucket")
	resticS3Prefix := fs.String("restic-s3-prefix", "", "S3 key prefix")
	resticS3Region := fs.String("restic-s3-region", "", "S3 region")
	resticS3CredentialsFile := fs.String("restic-s3-credentials-file", "", "AWS shared-credentials Secret file")
	resticS3Profile := fs.String("restic-s3-profile", "default", "AWS profile in the restic S3 credentials file")
	resticS3AllowInsecureHTTP := fs.Bool("restic-s3-allow-insecure-http", false, "allow http for a loopback S3 harness endpoint")
	resticSSHUser := fs.String("restic-ssh-user", "", "SSH user for an sftp restic repository")
	resticSSHHost := fs.String("restic-ssh-host", "", "SSH host for an sftp restic repository")
	resticSSHPath := fs.String("restic-ssh-path", "", "absolute repository path on the SSH host")
	resticSSHPort := fs.Int("restic-ssh-port", 0, "SSH port (0 uses the SSH configuration)")
	resticInit := fs.Bool("restic-init", false, "initialize the configured restic repository, print a JSON report and exit")
	resticCheck := fs.Bool("restic-check", false, "check the configured restic repository, print a JSON report and exit")
	heartbeatHint := fs.Duration("heartbeat-hint", 5*time.Minute, "heartbeat cadence returned to every Agent (15s-1h)")
	gotifyURL := fs.String("gotify-url", "", "optional Gotify base URL for event notifications")
	gotifyTokenFile := fs.String("gotify-token-file", "", "file holding the Gotify application token (mode 0600)")
	allowInsecureGotify := fs.Bool("allow-insecure-gotify", false, "allow a loopback plain-HTTP Gotify URL (integration harness only)")
	notificationInterval := fs.Duration("notification-interval", 30*time.Second, "cadence of the notification delivery pass")
	healthchecksURL := fs.String("healthchecks-url", "", "optional Healthchecks.io base URL for task check-ins")
	healthchecksTokenFile := fs.String("healthchecks-token-file", "", "file holding the Healthchecks project API key (mode 0600)")
	allowInsecureHealthchecks := fs.Bool("allow-insecure-healthchecks", false, "allow a loopback plain-HTTP Healthchecks URL (integration harness only)")
	healthchecksInterval := fs.Duration("healthchecks-interval", 30*time.Second, "cadence of the Healthchecks reconciliation and delivery pass")
	healthchecksFailureThreshold := fs.Int("healthchecks-failure-threshold", 0, "consecutive terminal check-in failures before an alert (0 uses the service default)")
	// Issue #45 malware scanning. ClamAV is optional and disabled by default; when it is disabled the
	// run records `disabled` for every attachment, which excludes them from the ordinary ZIP rather
	// than describing them as clean. A configured-but-unreachable scanner refuses the export.
	clamavSocket := fs.String("clamav-socket", "", "optional clamd Unix socket for attachment scanning (enables scanning)")
	clamavAddress := fs.String("clamav-address", "", "optional clamd host:port for attachment scanning (loopback unless --clamav-allow-remote)")
	clamavAllowRemote := fs.Bool("clamav-allow-remote", false, "allow a non-loopback clamd TCP address")
	clamavTimeout := fs.Duration("clamav-timeout", 30*time.Second, "deadline of one attachment scan (1s-5m)")
	clamavStaleAfter := fs.Duration("clamav-signature-stale-after", 7*24*time.Hour, "age after which a signature database is reported stale")
	clamavVersionCacheTTL := fs.Duration("clamav-version-cache-ttl", time.Minute, "how long a clamd VERSION reply is reused before asking again (1s-1h; a quarantine release always re-reads it)")
	// Issue #45 archive inspection bounds. They are operator-adjustable within a hard ceiling, so a
	// larger archive can be inspected on a bigger host without letting one attachment become an
	// unbounded read. Zero keeps the baseline default; an out-of-range value fails startup.
	archiveDepth := fs.Int("archive-max-depth", 0, "recursive archive inspection depth (0 uses the default 5; 1-32)")
	archiveExpandedBytes := fs.Int64("archive-max-expanded-bytes", 0, "total expanded bytes per attachment (0 uses the default 500 MiB; at most 8 GiB)")
	archiveFiles := fs.Int("archive-max-files", 0, "archive entries inspected per attachment (0 uses the default 5000; at most 1000000)")
	archiveTimeout := fs.Duration("archive-timeout", 0, "wall-clock bound of one archive walk (0 uses the default 60s; 1s-10m)")
	// Issue #47 evidence export jobs. The private temporary directory is created 0700 and every
	// artifact is 0600; the quotas bound the queue, execution and disk.
	exportDir := fs.String("export-dir", "", "private evidence-export storage directory (default <data-dir>/evidence-exports)")
	exportTTL := fs.Duration("export-ttl", controlexport.DefaultRetention, "temporary evidence-artifact lifetime (1m-7d)")
	exportDownloadGrace := fs.Duration("export-download-grace", controlexport.DefaultDownloadGrace, "grace for an already-open transfer after expiry (0-1h)")
	exportMaxBytes := fs.Int64("export-max-bytes", controlexport.DefaultMaxPackageBytes, "maximum size of one evidence package")
	exportMaxDocumentBytes := fs.Int64("export-max-document-bytes", controlexport.DefaultMaxDocumentBytes, "maximum size of one evidence document")
	exportMaxDocuments := fs.Int("export-max-documents", controlexport.DefaultMaxDocuments, "maximum evidence documents per export")
	exportMaxAttachments := fs.Int("export-max-attachments", controlexport.DefaultMaxAttachments, "maximum attachments per export")
	exportUserConcurrent := fs.Int("export-user-concurrency", controlexport.DefaultUserConcurrent, "maximum concurrent exports per creator")
	exportInstanceConcurrent := fs.Int("export-instance-concurrency", controlexport.DefaultInstanceConcurrent, "maximum concurrent exports instance-wide")
	exportUserQueue := fs.Int("export-user-queue", controlexport.DefaultUserQueue, "maximum queued exports per creator")
	exportInstanceQueue := fs.Int("export-instance-queue", controlexport.DefaultInstanceQueue, "maximum queued exports instance-wide")
	exportDailyLimit := fs.Int("export-daily-limit", controlexport.DefaultDailyPerUser, "maximum exports per creator per UTC day")
	exportUserStorage := fs.Int64("export-user-storage-bytes", controlexport.DefaultUserStorageBytes, "reserved and occupied export storage per creator")
	exportInstanceStorage := fs.Int64("export-instance-storage-bytes", controlexport.DefaultInstanceStorageBytes, "reserved and occupied export storage instance-wide")
	exportMinFree := fs.Int64("export-min-free-bytes", controlexport.DefaultMinFreeBytes, "free disk headroom retained by the export store")
	exportJobLease := fs.Duration("export-job-lease", controlexport.DefaultJobLease, "export worker lease (1m-1h)")
	exportWorkerInterval := fs.Duration("export-worker-interval", controlexport.DefaultWorkerInterval, "cadence of the export worker (0 disables it)")
	exportSweepInterval := fs.Duration("export-sweep-interval", controlexport.DefaultSweepInterval, "cadence of the export lease/expiry/cleanup sweep (0 disables it)")
	exportCleanupBatch := fs.Int("export-cleanup-batch", controlexport.DefaultCleanupBatch, "cleanup jobs one sweep may claim")
	exportCleanupBaseDelay := fs.Duration("export-cleanup-base-delay", controlexport.DefaultCleanupBaseDelay, "first retry delay of a failed export cleanup (1s-24h)")
	exportCleanupMaxDelay := fs.Duration("export-cleanup-max-delay", controlexport.DefaultCleanupMaxDelay, "cap of the exponential export-cleanup retry delay (base-24h)")
	exportCleanupMaxAttempts := fs.Int("export-cleanup-max-attempts", controlexport.DefaultCleanupMaxAttempts, "attempts before an export-cleanup failure is terminal (1-100)")
	exportHoldReviewInterval := fs.Duration("export-hold-review-interval", domain.DefaultLegalHoldReviewInterval, "Legal Hold review cadence (24h-3650d)")
	mcpExportReminderWindow := fs.Duration("mcp-export-reminder-window", mcpexport.DefaultExpiryReminderWindow, "how long before an MCP export preauthorization expires to remind the Owner/Admin")
	mcpExportReminderInterval := fs.Duration("mcp-export-reminder-interval", 15*time.Minute, "MCP export preauthorization expiry reminder cadence (0 disables background reminders)")
	mcpMaxBodyBytes := fs.Int64("mcp-max-body-bytes", 1<<20, "maximum MCP request body size in bytes")
	mcpAllowedOrigins := fs.String("mcp-allowed-origins", "", "comma-separated additional browser origins accepted by the MCP endpoint")
	mcpAllowedHosts := fs.String("mcp-allowed-hosts", "", "comma-separated Host values accepted by the MCP endpoint (IP literals and localhost are accepted by default)")
	mcpListenKeepAlive := fs.Duration("mcp-listen-keepalive", 30*time.Second, "interval between MCP subscription stream keep-alive comments")
	mcpListenIdle := fs.Duration("mcp-listen-idle", 30*time.Minute, "idle timeout of an MCP subscription stream")
	mcpListenMaxLifetime := fs.Duration("mcp-listen-max-lifetime", time.Hour, "maximum lifetime of an MCP subscription stream")
	mcpListenMaxStreams := fs.Int("mcp-listen-max-streams", 128, "maximum concurrent MCP subscription streams")
	mcpRatePreset := fs.String("mcp-rate-preset", "medium", "MCP quota preset: low, medium, high or custom")
	mcpRateReadRPM := fs.Int("mcp-rate-read-rpm", 0, "override per-principal MCP read requests per minute (0 uses the preset)")
	mcpRateReadBurst := fs.Int("mcp-rate-read-burst", 0, "override per-principal MCP read burst (0 uses the preset)")
	mcpRateWriteRPM := fs.Int("mcp-rate-write-rpm", 0, "override per-principal MCP write requests per minute (0 uses the preset)")
	mcpRateWriteBurst := fs.Int("mcp-rate-write-burst", 0, "override per-principal MCP write burst (0 uses the preset)")
	mcpRateGlobalReadRPM := fs.Int("mcp-rate-global-read-rpm", 0, "override instance MCP read requests per minute (0 uses the preset)")
	mcpRateGlobalReadBurst := fs.Int("mcp-rate-global-read-burst", 0, "override instance MCP read burst (0 uses the preset)")
	mcpRateGlobalWriteRPM := fs.Int("mcp-rate-global-write-rpm", 0, "override instance MCP write requests per minute (0 uses the preset)")
	mcpRateGlobalWriteBurst := fs.Int("mcp-rate-global-write-burst", 0, "override instance MCP write burst (0 uses the preset)")
	mcpRateSystemReadRPM := fs.Int("mcp-rate-system-read-rpm", 0, "override MCP system-overload read requests per minute (0 uses the preset)")
	mcpRateSystemReadBurst := fs.Int("mcp-rate-system-read-burst", 0, "override MCP system-overload read burst (0 uses the preset)")
	mcpRateSystemWriteRPM := fs.Int("mcp-rate-system-write-rpm", 0, "override MCP system-overload write requests per minute (0 uses the preset)")
	mcpRateSystemWriteBurst := fs.Int("mcp-rate-system-write-burst", 0, "override MCP system-overload write burst (0 uses the preset)")
	mcpRateMaxBuckets := fs.Int("mcp-rate-max-buckets", 4096, "maximum live MCP quota buckets")
	mcpAccessTokenTTL := fs.Duration("mcp-access-token-ttl", 30*time.Minute, "lifetime of an OAuth client-credentials access token")
	mcpClientSecretOverlap := fs.Duration("mcp-client-secret-overlap", time.Hour, "overlap window for a rotated OAuth client secret")
	mcpClientSecretRotationInterval := fs.Duration("mcp-client-secret-rotation-interval", 30*24*time.Hour, "maximum age of an OAuth client secret before the automatic rotation pass")
	mcpClientSecretRotationCheck := fs.Duration("mcp-client-secret-rotation-check", time.Hour, "automatic OAuth client secret rotation pass cadence (0 disables)")
	mcpClientSecretRotationDir := fs.String("mcp-client-secret-rotation-dir", "", "protected directory receiving automatically rotated client secrets (enables server-side auto rotation)")
	mcpCredentialReminderWindow := fs.Duration("mcp-credential-reminder-window", 7*24*time.Hour, "how long before expiry a credential reminder is emitted")
	mcpCredentialReminderInterval := fs.Duration("mcp-credential-reminder-interval", time.Hour, "credential expiry reminder cadence (0 disables background reminders)")
	mcpMaxCredentialsPerAgent := fs.Int("mcp-max-credentials-per-agent", 20, "maximum credentials one Agent may hold")
	mcpIssuer := fs.String("mcp-issuer", "", "issuer bound to OAuth client credentials (default: --public-origin, then fleetops)")
	auditCheckpointEvents := fs.Int64("audit-checkpoint-events", 1000, "create a signed audit checkpoint after this many events (0 disables the count trigger)")
	auditCheckpointInterval := fs.Duration("audit-checkpoint-interval", 24*time.Hour, "maximum age of an audit checkpoint (0 disables the interval trigger)")
	auditAnchorFile := fs.String("audit-anchor-file", "", "optional 0600 append-only file that mirrors signed audit checkpoints")
	verifyAudit := fs.Bool("verify-audit", false, "verify the retained audit chain, print a JSON report and exit")
	auditCheckpointNow := fs.Bool("audit-checkpoint-now", false, "create one signed audit checkpoint and exit")
	auditVerifyMaxEvents := fs.Int("audit-verify-max-events", 50000, "maximum retained audit events one verification run recomputes (truncated is reported, not broken)")
	auditRetentionDefault := fs.Duration("audit-retention-default", 0, "default audit retention (0 keeps events indefinitely)")
	auditRetentionAuth := fs.Duration("audit-retention-auth", 0, "retention for auth.* audit events (0 keeps indefinitely)")
	auditRetentionPolicy := fs.Duration("audit-retention-policy", 0, "retention for policy.* and collection_policy.* audit events (0 keeps indefinitely)")
	auditRetentionTask := fs.Duration("audit-retention-task", 0, "retention for task.* audit events (0 keeps indefinitely)")
	auditRetentionAgent := fs.Duration("audit-retention-agent", 0, "retention for agent.* audit events (0 keeps indefinitely)")
	auditRetentionSecurity := fs.Duration("audit-retention-security", 0, "retention for security.* audit events (0 keeps indefinitely)")
	taskLease := fs.Duration("task-lease", tasks.DefaultLease, "task claim lease duration (15s-10m)")
	taskSweep := fs.Duration("task-sweep-interval", 15*time.Second, "cadence of the expired-lease and expired-TTL sweep (0 disables it)")
	taskTTL := fs.Duration("task-ttl", tasks.DefaultTaskTTL, "maximum lifetime of a submitted task (1m-24h, clamped to the plan approval window)")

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
	retentionPolicy := maintenance.RetentionPolicy{
		MetricSamples:          *retentionRawSamples,
		MetricAggregates:       *retentionAggregates,
		Heartbeats:             *retentionHeartbeats,
		Events:                 *retentionEvents,
		TaskResults:            *retentionTaskResults,
		NotificationDeliveries: *retentionNotificationDeliveries,
		ResourceGraphHistory:   *retentionResourceHistory,
		ExportMetadata:         *retentionExportMetadata,
		DownloadRecords:        *retentionDownloadRecords,
		EvidenceArtifacts:      *retentionEvidenceArtifacts,
		BatchSize:              *retentionBatchSize,
		MaxBatchesPerRun:       *retentionMaxBatches,
	}
	if err := retentionPolicy.Normalize().Validate(); err != nil {
		return fmt.Errorf("retention policy: %w", err)
	}
	if *retentionInterval < 0 {
		return fmt.Errorf("retention interval must not be negative, got %s", *retentionInterval)
	}
	if *retentionNotificationObservations < time.Second {
		return fmt.Errorf("notification observation retention must be at least one second, got %s", *retentionNotificationObservations)
	}
	if *backupInterval < 0 {
		return fmt.Errorf("backup interval must not be negative, got %s", *backupInterval)
	}
	if *backupRetain < 0 || *backupRetain > maintenance.MaxBackupRetain {
		return fmt.Errorf("backup retain is outside [0, %d] (0 uses the default): %d", maintenance.MaxBackupRetain, *backupRetain)
	}
	resticEnabled := strings.TrimSpace(*resticBackend) != ""
	resticOptionsSet := anyResticOptionSet(
		*resticPasswordFile, *resticCacheDir, *resticRestoreRoot, *resticLocalPath,
		*resticS3Endpoint, *resticS3Bucket, *resticS3Prefix, *resticS3Region,
		*resticS3CredentialsFile, *resticSSHUser, *resticSSHHost, *resticSSHPath,
	) || *resticS3AllowInsecureHTTP || *resticSSHPort != 0 ||
		*resticS3Profile != "default" || *resticBinary != "restic"
	if !resticEnabled && (resticOptionsSet || *resticInit || *resticCheck) {
		return errors.New("--restic-backend is required when any restic option or one-shot command is set")
	}
	if *resticInit && *resticCheck {
		return errors.New("--restic-init and --restic-check are mutually exclusive")
	}
	if *heartbeatHint < 15*time.Second || *heartbeatHint > time.Hour {
		return fmt.Errorf("heartbeat hint is outside [15s, 1h]: %s", *heartbeatHint)
	}
	if *notificationInterval <= 0 {
		return fmt.Errorf("notification interval must be positive, got %s", *notificationInterval)
	}
	if *healthchecksInterval <= 0 {
		return fmt.Errorf("healthchecks interval must be positive, got %s", *healthchecksInterval)
	}
	if *healthchecksFailureThreshold < 0 {
		return fmt.Errorf("healthchecks failure threshold must not be negative, got %d", *healthchecksFailureThreshold)
	}
	if *healthchecksURL != "" && *healthchecksTokenFile == "" {
		return errors.New("healthchecks token file is required when Healthchecks is configured")
	}
	if *verifyAudit && *auditCheckpointNow {
		return errors.New("--verify-audit and --audit-checkpoint-now are mutually exclusive")
	}
	if *auditCheckpointEvents < 0 {
		return fmt.Errorf("audit checkpoint event threshold must not be negative")
	}
	if *auditCheckpointInterval < 0 {
		return fmt.Errorf("audit checkpoint interval must not be negative")
	}
	if *auditCheckpointEvents == 0 && *auditCheckpointInterval == 0 {
		return errors.New("at least one audit checkpoint trigger must be positive; both zero would never create a checkpoint")
	}
	if *auditVerifyMaxEvents < 0 {
		return fmt.Errorf("audit verification event cap must not be negative")
	}
	for name, retention := range map[string]time.Duration{
		"default":  *auditRetentionDefault,
		"auth":     *auditRetentionAuth,
		"policy":   *auditRetentionPolicy,
		"task":     *auditRetentionTask,
		"agent":    *auditRetentionAgent,
		"security": *auditRetentionSecurity,
	} {
		if retention < 0 {
			return fmt.Errorf("audit retention %s must not be negative", name)
		}
	}
	if *dataDir == "" {
		return errors.New("data directory is required")
	}
	if *exportDir == "" {
		*exportDir = filepath.Join(*dataDir, "evidence-exports")
	}
	if *exportTTL < time.Minute || *exportTTL > 7*24*time.Hour {
		return fmt.Errorf("export TTL is outside [1m, 7d]: %s", *exportTTL)
	}
	if *exportDownloadGrace < 0 || *exportDownloadGrace > time.Hour {
		return fmt.Errorf("export download grace is outside [0, 1h]: %s", *exportDownloadGrace)
	}
	if *exportJobLease < time.Minute || *exportJobLease > time.Hour {
		return fmt.Errorf("export job lease is outside [1m, 1h]: %s", *exportJobLease)
	}
	if *exportWorkerInterval < 0 || *exportSweepInterval < 0 {
		return errors.New("export worker and sweep intervals must not be negative")
	}
	exportLimits := controlexport.Limits{
		MaxPackageBytes:      *exportMaxBytes,
		MaxDocumentBytes:     *exportMaxDocumentBytes,
		MaxDocuments:         *exportMaxDocuments,
		MaxAttachments:       *exportMaxAttachments,
		UserConcurrent:       *exportUserConcurrent,
		InstanceConcurrent:   *exportInstanceConcurrent,
		UserQueue:            *exportUserQueue,
		InstanceQueue:        *exportInstanceQueue,
		DailyPerUser:         *exportDailyLimit,
		UserStorageBytes:     *exportUserStorage,
		InstanceStorageBytes: *exportInstanceStorage,
		MinFreeBytes:         *exportMinFree,
	}.Normalize()
	if err := exportLimits.Validate(); err != nil {
		return fmt.Errorf("export limits: %w", err)
	}
	if *exportCleanupBatch < 1 || *exportCleanupBatch > 500 {
		return fmt.Errorf("export cleanup batch is outside [1, 500]: %d", *exportCleanupBatch)
	}
	if *exportCleanupBaseDelay < time.Second || *exportCleanupBaseDelay > 24*time.Hour {
		return fmt.Errorf("export cleanup base delay is outside [1s, 24h]: %s", *exportCleanupBaseDelay)
	}
	if *exportCleanupMaxDelay < *exportCleanupBaseDelay || *exportCleanupMaxDelay > 24*time.Hour {
		return fmt.Errorf("export cleanup max delay is outside [%s, 24h]: %s", *exportCleanupBaseDelay, *exportCleanupMaxDelay)
	}
	if *exportCleanupMaxAttempts < 1 || *exportCleanupMaxAttempts > 100 {
		return fmt.Errorf("export cleanup max attempts is outside [1, 100]: %d", *exportCleanupMaxAttempts)
	}
	if *exportHoldReviewInterval < 24*time.Hour || *exportHoldReviewInterval > 3650*24*time.Hour {
		return fmt.Errorf("export Legal Hold review interval is outside [24h, 3650d]: %s", *exportHoldReviewInterval)
	}
	if *mcpExportReminderInterval < 0 {
		return errors.New("MCP export preauthorization reminder interval must not be negative")
	}
	if *mcpExportReminderWindow <= 0 || *mcpExportReminderWindow > 90*24*time.Hour {
		return fmt.Errorf("MCP export preauthorization reminder window is outside (0, 90d]: %s", *mcpExportReminderWindow)
	}
	if *mcpMaxBodyBytes <= 0 {
		return fmt.Errorf("MCP maximum body size must be positive, got %d", *mcpMaxBodyBytes)
	}
	if *mcpListenKeepAlive <= 0 || *mcpListenIdle <= 0 || *mcpListenMaxLifetime <= 0 || *mcpListenMaxStreams <= 0 {
		return errors.New("MCP listen keep-alive, idle, maximum lifetime and maximum streams must all be positive")
	}
	if *mcpRateMaxBuckets < 16 {
		return errors.New("MCP rate-limit bucket bound must be at least 16")
	}
	if *mcpCredentialReminderInterval < 0 {
		return errors.New("MCP credential reminder interval must not be negative")
	}
	if *mcpMaxCredentialsPerAgent < 1 || *mcpMaxCredentialsPerAgent > 100 {
		return errors.New("MCP maximum credentials per Agent must be between 1 and 100")
	}
	if *mcpClientSecretRotationCheck < 0 {
		return errors.New("MCP client-secret rotation check interval must not be negative")
	}
	if *mcpClientSecretRotationDir != "" && *mcpClientSecretRotationCheck == 0 {
		return errors.New("MCP client-secret rotation delivery requires a positive check interval")
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	absoluteDataDir, err := filepath.Abs(*dataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	writeFreezePath := strings.TrimSpace(*writeFreezeFile)
	if writeFreezePath == "" {
		writeFreezePath = filepath.Join(absoluteDataDir, "disaster-recovery", "write.freeze")
	}
	if err := os.MkdirAll(filepath.Dir(writeFreezePath), 0o700); err != nil {
		return fmt.Errorf("create write-freeze marker directory: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(*dataDir, "fleetops.db"),
		BackupDirectory:  filepath.Join(*dataDir, "backups"),
		RestoreWorkspace: filepath.Join(*dataDir, "restore", "store"),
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

	var resticEngine maintenance.ResticEngine
	if resticEnabled {
		absoluteDataDir, resolveErr := filepath.Abs(*dataDir)
		if resolveErr != nil {
			return fmt.Errorf("resolve data directory for restic: %w", resolveErr)
		}
		cacheDirectory := strings.TrimSpace(*resticCacheDir)
		if cacheDirectory == "" {
			cacheDirectory = filepath.Join(absoluteDataDir, "cache", "restic")
		}
		restoreRoot := strings.TrimSpace(*resticRestoreRoot)
		if restoreRoot == "" {
			restoreRoot = filepath.Join(absoluteDataDir, "restore", "restic")
		}
		engine, engineErr := maintenance.NewResticEngine(store, restic.Config{
			Binary:         *resticBinary,
			PasswordFile:   *resticPasswordFile,
			CacheDirectory: cacheDirectory,
			RestoreRoot:    restoreRoot,
			Logger:         logger,
			Backend: restic.BackendConfig{
				Kind: restic.BackendKind(*resticBackend),
				Local: restic.LocalConfig{
					Path: *resticLocalPath,
				},
				S3: restic.S3Config{
					Endpoint:          *resticS3Endpoint,
					Bucket:            *resticS3Bucket,
					Prefix:            *resticS3Prefix,
					Region:            *resticS3Region,
					CredentialsFile:   *resticS3CredentialsFile,
					Profile:           *resticS3Profile,
					AllowInsecureHTTP: *resticS3AllowInsecureHTTP,
				},
				SSH: restic.SSHConfig{
					User: *resticSSHUser,
					Host: *resticSSHHost,
					Path: *resticSSHPath,
					Port: *resticSSHPort,
				},
			},
		})
		if engineErr != nil {
			return fmt.Errorf("configure restic off-host backup: %w", engineErr)
		}
		resticEngine = engine
		if *resticInit {
			result, initErr := engine.Init(ctx)
			report := resticOperationReport{
				Operation:          "restic-init",
				Status:             "succeeded",
				Backend:            result.Backend,
				Repository:         result.Repository,
				AlreadyInitialized: result.AlreadyInitialized,
				DurationMS:         result.Duration.Milliseconds(),
			}
			if initErr != nil {
				report.Status = "failed"
				report.ErrorCode = string(restic.CodeOf(initErr))
			}
			if encodeErr := json.NewEncoder(stdout).Encode(report); encodeErr != nil {
				return fmt.Errorf("write restic init report: %w", encodeErr)
			}
			if initErr != nil {
				return fmt.Errorf("initialize restic repository: %w", initErr)
			}
			return nil
		}
		if *resticCheck {
			result, checkErr := engine.Check(ctx)
			report := resticOperationReport{
				Operation:  "restic-check",
				Status:     "succeeded",
				Backend:    result.Backend,
				Repository: result.Repository,
				DurationMS: result.Duration.Milliseconds(),
			}
			if checkErr != nil {
				report.Status = "failed"
				report.ErrorCode = string(restic.CodeOf(checkErr))
			}
			if encodeErr := json.NewEncoder(stdout).Encode(report); encodeErr != nil {
				return fmt.Errorf("write restic check report: %w", encodeErr)
			}
			if checkErr != nil {
				return fmt.Errorf("check restic repository: %w", checkErr)
			}
			return nil
		}
	}

	// Audit verification is read-only and needs only the public verifier. Signing a
	// checkpoint needs the isolated 0600 key, so the key is created only on the serving path.
	auditVerifier := identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint}
	if *verifyAudit {
		// Verification pins the configured checkpoint key when it is present. An offline
		// verifier can still check a checkpoint's self-consistency without it, but a
		// deployment that wants signer authenticity must keep this file.
		if existingKey, keyErr := identity.NewNamedFileStore(*dataDir, identity.AuditKeyFileName).Load(); keyErr == nil {
			auditVerifier.KeyID = existingKey.Fingerprint
		} else if !errors.Is(keyErr, identity.ErrKeyMissing) {
			return fmt.Errorf("load audit checkpoint key for verification: %w", keyErr)
		}
	}
	var auditAnchor auditcore.Anchor = auditcore.NoopAnchor{}
	if *auditAnchorFile != "" {
		auditAnchor = auditcore.NewFileAnchor(*auditAnchorFile)
	}
	var auditSigner auditcore.Signer
	if !*verifyAudit {
		auditKey, _, keyErr := identity.NewNamedFileStore(*dataDir, identity.AuditKeyFileName).LoadOrCreate()
		if keyErr != nil {
			return fmt.Errorf("load audit checkpoint key: %w", keyErr)
		}
		// The checkpoint key is a separate file from the Agent identity key: an Agent key
		// compromise must not let an attacker sign audit checkpoints.
		auditSigner = identity.PurposeSigner{
			Key:     auditKey,
			Purpose: identity.SigningContextAuditCheckpoint,
		}
		auditVerifier.KeyID = auditKey.Fingerprint
	}
	auditRetention := domain.AuditRetentionPolicy{Default: *auditRetentionDefault}
	addRetention := func(name, prefix string, retain time.Duration) {
		if retain > 0 {
			auditRetention.Categories = append(auditRetention.Categories, domain.AuditRetentionCategory{
				Name:           name,
				ActionPrefixes: []string{prefix},
				Retain:         retain,
			})
		}
	}
	addRetention("auth", "auth.", *auditRetentionAuth)
	addRetention("policy", "policy.", *auditRetentionPolicy)
	addRetention("collection_policy", "collection_policy.", *auditRetentionPolicy)
	addRetention("task", "task.", *auditRetentionTask)
	addRetention("agent", "agent.", *auditRetentionAgent)
	addRetention("security", "security.", *auditRetentionSecurity)
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{
		Store:    store,
		Signer:   auditSigner,
		Verifier: auditVerifier,
		Checkpoint: controlplaneaudit.CheckpointPolicy{
			MaxEvents:   *auditCheckpointEvents,
			MaxInterval: *auditCheckpointInterval,
		},
		Retention: auditRetention,
		Anchor:    auditAnchor,
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("build audit service: %w", err)
	}
	if *auditCheckpointNow {
		checkpoint, checkpointErr := auditService.CreateCheckpoint(ctx, app.Actor{
			Principal: domain.Principal{Kind: domain.PrincipalKindUser, ID: "controlplane", DisplayName: "Control Plane"},
			Role:      domain.RoleOwner,
			Scopes:    []domain.ResourceScope{domain.InstanceScope()},
			Transport: domain.TransportInternal,
		})
		if checkpointErr != nil {
			return fmt.Errorf("create audit checkpoint: %w", checkpointErr)
		}
		return json.NewEncoder(stdout).Encode(checkpoint)
	}
	if *verifyAudit {
		if auditVerifier.KeyID == "" {
			if _, checkpointErr := store.Audit().LatestCheckpoint(ctx); checkpointErr == nil {
				return errors.New("audit checkpoint key is missing; refusing to verify signatures without a trusted key")
			} else if !errors.Is(checkpointErr, persistence.ErrNotFound) {
				return fmt.Errorf("read audit checkpoint for key pinning: %w", checkpointErr)
			}
		}
		report, verifyErr := auditService.Verify(ctx, app.AuditVerificationOptions{
			VerifyAnchors: true,
			MaxEvents:     *auditVerifyMaxEvents,
		})
		if encodeErr := json.NewEncoder(stdout).Encode(report); encodeErr != nil {
			return fmt.Errorf("write audit verification report: %w", encodeErr)
		}
		if verifyErr != nil {
			return fmt.Errorf("verify audit chain: %w", verifyErr)
		}
		if report.Status == domain.AuditVerificationBroken {
			return errors.New("audit chain verification failed")
		}
		return nil
	}
	go auditService.RunCheckpointLoop(ctx, time.Minute)

	// Policy resolution runs before telemetry construction because heartbeat acknowledgements
	// carry the current configuration revision. The Agent uses that token to fetch an updated
	// policy immediately instead of waiting for the periodic sync.
	policyService, err := policy.New(policy.Config{
		Repository: store.Policies(),
		Nodes:      store.Nodes(),
		Groups:     store.NodeGroups(),
		Agents:     store.Agents(),
		Audit:      auditService,
		AuditTx:    auditService,
		Tx:         store,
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
		// The discovery decision store is wired directly: it is a read only, so ingestion does
		// not need the discovery application service (built later) and cannot accidentally
		// decide anything on the Agent's behalf.
		Decisions: store.Discovery(),
		Logger:    logger,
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

	// The graph needs auth for denials before the engine can be built.
	// Bind the engine once during startup, before serving any account edits.
	var taskService *tasks.Service
	revokeUserTasks := func(ctx context.Context, repos persistence.Repositories, id domain.UserID, now domain.Timestamp) (int, func(), error) {
		if taskService == nil {
			return 0, nil, errors.New("task engine unavailable")
		}
		return taskService.RevokeUserTasksTx(ctx, repos, id, now)
	}
	changeGrants := func(ctx context.Context, repos persistence.Repositories, change func() error) (func(), error) {
		if taskService == nil {
			return nil, errors.New("task engine unavailable")
		}
		return taskService.ChangeGrantsTx(ctx, repos, change)
	}
	service, err := authsvc.New(store, authsvc.Config{
		SessionPolicy:     sessionPolicy,
		Logger:            logger,
		Audit:             auditService,
		RevokeUserTasksTx: revokeUserTasks,
		ChangeGrantsTx:    changeGrants,
	})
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
	nodeService, err := nodes.New(nodes.Config{Store: store, Logger: logger, Audit: auditService})
	if err != nil {
		return fmt.Errorf("build node service: %w", err)
	}

	// The Resource Graph service is built before the Task Engine: plan creation freezes its #41
	// impact analysis, and submission re-runs that analysis as an execution precondition. Wiring it
	// through the Task Engine's narrow port keeps the plan/approval chain on one service.
	resourceGraphService, err := resourcegraph.New(resourcegraph.Config{
		Store:   store,
		Audit:   auditService,
		Denials: service,
		Logger:  logger,
	})
	if err != nil {
		return fmt.Errorf("build resource graph service: %w", err)
	}

	// The malware scanner is resolved before the evidence service so a misconfigured ClamAV stops
	// startup instead of appearing as an unexplained refusal at export time. An unconfigured scanner
	// is deliberately not an error: it means "disabled", which the run record states explicitly.
	scanner, err := buildScanner(scannerConfig{
		SocketPath:      *clamavSocket,
		Address:         *clamavAddress,
		AllowRemote:     *clamavAllowRemote,
		Timeout:         *clamavTimeout,
		StaleAfter:      *clamavStaleAfter,
		VersionCacheTTL: *clamavVersionCacheTTL,
	})
	if err != nil {
		return fmt.Errorf("configure malware scanner: %w", err)
	}
	if scanner == nil {
		logger.Info("malware scanning is disabled; unscanned attachments are excluded from the ordinary ZIP")
	}
	archiveLimits, err := buildArchiveLimits(archiveConfig{
		Depth:         *archiveDepth,
		ExpandedBytes: *archiveExpandedBytes,
		Files:         *archiveFiles,
		Timeout:       *archiveTimeout,
	})
	if err != nil {
		return fmt.Errorf("configure archive inspection: %w", err)
	}

	// The evidence snapshot service reads task, approval, audit, node and configuration-drift state,
	// so it is built after those are available and before the Task Engine starts serving. It also
	// owns the #45 export-preparation pass, which reuses the same store, audit chain and scope rules.
	evidenceService, err := controlevidence.New(controlevidence.Config{
		Store:   store,
		Audit:   auditService,
		Denials: service,
		Logger:  logger,
		Redaction: controlevidence.RedactionConfig{
			Scanner:       scanner,
			ArchiveLimits: archiveLimits,
		},
	})
	if err != nil {
		return fmt.Errorf("build evidence snapshot service: %w", err)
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
		queue := domain.DefaultNotificationQueuePolicy()
		queue.SeenRetention = domain.Seconds(int64(*retentionNotificationObservations / time.Second))
		notificationService, err = notify.New(notify.Config{
			Repository: store.Notifications(),
			Sender:     sender,
			Queue:      queue,
		})
		if err != nil {
			return fmt.Errorf("build notification service: %w", err)
		}
		go runNotificationLoop(ctx, notificationService, *notificationInterval, logger)
		logger.Info("notification delivery enabled", slog.Duration("interval", *notificationInterval))
	} else {
		logger.Info("notification delivery disabled: no Gotify URL configured")
	}

	var holdNotifier controlexport.LegalHoldNotifier
	var exportPreauthorizationNotifier app.ExportPreauthorizationExpiryNotifier
	if notificationService != nil {
		holdNotifier = notificationService
		exportPreauthorizationNotifier = notificationService
	}

	// The export service owns the durable queue, the private staging/artifact directory, the
	// queue and storage quotas and the retryable cleanup queue. It consumes the frozen #44
	// snapshot and the #45 preparation pass, so it is built after the evidence service. Packaging
	// still uses the issue-local strict container; #46's evidencepkg and AES-256 Web delivery
	// remain unwired. #48 is the MCP resource path and never carries an AES passphrase (see
	// docs/EVIDENCE-JOBS.md).
	exportService, err := controlexport.New(controlexport.Config{
		Store:              store,
		AuditTx:            auditService,
		Denials:            service,
		Snapshots:          evidenceService,
		Redaction:          evidenceService,
		Packager:           controlexport.NewBundlePackager(exportLimits.MaxPackageBytes),
		StorageDir:         *exportDir,
		Logger:             logger,
		Limits:             exportLimits,
		Retention:          *exportTTL,
		DownloadGrace:      *exportDownloadGrace,
		JobLease:           *exportJobLease,
		WorkerInterval:     *exportWorkerInterval,
		SweepInterval:      *exportSweepInterval,
		CleanupBatch:       *exportCleanupBatch,
		CleanupBaseDelay:   *exportCleanupBaseDelay,
		CleanupMaxDelay:    *exportCleanupMaxDelay,
		CleanupMaxAttempts: *exportCleanupMaxAttempts,
		LegalHold:          controlexport.NewActiveHoldGuard(),
		HoldNotifier:       holdNotifier,
		ReviewInterval:     *exportHoldReviewInterval,
	})
	if err != nil {
		return fmt.Errorf("build export service: %w", err)
	}

	// One scheduler owns every retention category and the scheduled backup. Audit retention is
	// wired only when a policy is configured; a disabled policy must not produce an hourly
	// checkpoint-only run that looks like maintenance work.
	var auditMaintenance maintenance.AuditRetention
	if auditRetention.Default > 0 || len(auditRetention.Categories) > 0 {
		auditMaintenance = auditService
	}
	maintenanceService, err := maintenance.New(maintenance.Config{
		Store:                   store,
		Audit:                   auditMaintenance,
		Restic:                  resticEngine,
		BackupDirectory:         filepath.Join(*dataDir, "backups"),
		RestoreWorkspace:        filepath.Join(*dataDir, "restore", "backup"),
		StatePath:               filepath.Join(*dataDir, "maintenance", "status.json"),
		Policy:                  retentionPolicy,
		Exports:                 exportService,
		RetentionInterval:       *retentionInterval,
		BackupInterval:          *backupInterval,
		BackupRetain:            *backupRetain,
		SkipRestoreVerification: !*backupVerifyRestore,
		Logger:                  logger,
	})
	if err != nil {
		return fmt.Errorf("build maintenance service: %w", err)
	}
	if err := maintenanceService.Start(ctx); err != nil {
		return fmt.Errorf("start maintenance service: %w", err)
	}
	defer maintenanceService.Stop()

	if err := exportService.Start(ctx); err != nil {
		return fmt.Errorf("start export service: %w", err)
	}
	defer exportService.Stop()

	// Healthchecks is constructed before the Task Engine because the engine calls its observer
	// after every committed transition. The observer only enqueues a local row; the delivery pass
	// below owns every external call, so an outage cannot fail or delay a task.
	var (
		healthcheckService *healthchecks.Service
		transitionObserver domain.TaskTransitionObserver
	)
	if *healthchecksURL != "" {
		healthcheckClient, clientErr := healthchecks.NewClient(healthchecks.ClientConfig{
			BaseURL:           *healthchecksURL,
			TokenFile:         *healthchecksTokenFile,
			AllowInsecureHTTP: *allowInsecureHealthchecks,
		})
		if clientErr != nil {
			return fmt.Errorf("build Healthchecks adapter: %w", clientErr)
		}
		healthcheckQueue := domain.DefaultHealthcheckQueuePolicy()
		if *healthchecksFailureThreshold > 0 {
			healthcheckQueue.FailureThreshold = *healthchecksFailureThreshold
		}
		healthcheckService, err = healthchecks.New(healthchecks.Config{
			Store:  store,
			API:    healthcheckClient,
			Audit:  auditService,
			Queue:  healthcheckQueue,
			Logger: logger,
		})
		if err != nil {
			return fmt.Errorf("build healthcheck service: %w", err)
		}
		transitionObserver = healthcheckService
		go runHealthcheckLoop(ctx, healthcheckService, *healthchecksInterval, logger)
		logger.Info("healthcheck task binding enabled", slog.Duration("interval", *healthchecksInterval))
	} else {
		logger.Info("healthcheck task binding disabled: no Healthchecks URL configured")
	}

	// The Task Engine is constructed after the audit service: every state change it accepts is
	// chained in the same transaction, so a task change that cannot be audited does not commit.
	// The event broker feeds the MCP subscription channel; it is best-effort and never blocks a
	// committed state change.
	taskEvents := tasks.NewBroker(128)
	defer taskEvents.Close()
	taskService, err = tasks.New(tasks.Config{
		Store:         store,
		AuditTx:       auditService,
		Tx:            store,
		ReadTx:        store,
		LeaseDuration: *taskLease,
		TaskTTL:       *taskTTL,
		Impact:        resourceGraphService,
		Logger:        logger,
		Events:        taskEvents,
		Transitions:   transitionObserver,
	})
	if err != nil {
		return fmt.Errorf("build task engine: %w", err)
	}
	taskSweeper, err := tasks.NewSweeper(tasks.SweeperConfig{
		Engine:   taskService,
		Interval: *taskSweep,
		Logger:   logger,
	})
	if err != nil {
		return fmt.Errorf("build task sweep: %w", err)
	}
	if err := taskSweeper.Start(ctx); err != nil {
		return fmt.Errorf("start task sweep: %w", err)
	}
	defer taskSweeper.Stop()

	agentService, err := agents.New(agents.Config{Store: store, Logger: logger, TaskRevoker: taskService})
	if err != nil {
		return fmt.Errorf("build agent enrollment service: %w", err)
	}
	operationsService, err := operationService.New(operationService.Config{
		Store:   store,
		Plans:   taskService,
		Denials: service,
		Logger:  logger,
	})
	if err != nil {
		return fmt.Errorf("build controlled operation service: %w", err)
	}
	discoveryService, err := discovery.New(discovery.Config{Store: store, Logger: logger})
	if err != nil {
		return fmt.Errorf("build discovery service: %w", err)
	}
	driftService, err := controldrift.New(controldrift.Config{Store: store})
	if err != nil {
		return fmt.Errorf("build configuration drift service: %w", err)
	}
	watchtowerService, err := controlwatchtower.New(controlwatchtower.Config{
		Store:   store,
		Denials: service,
		Logger:  logger,
	})
	if err != nil {
		return fmt.Errorf("build watchtower service: %w", err)
	}
	packageService, err := controppackages.New(controppackages.Config{
		Store:   store,
		Plans:   taskService,
		Denials: service,
		Logger:  logger,
	})
	if err != nil {
		return fmt.Errorf("build package update service: %w", err)
	}
	logger.Info("package update service enabled")
	logService, err := controllogs.New(controllogs.Config{
		Store:  store,
		Audit:  auditService,
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("build log service: %w", err)
	}
	defer logService.Close()
	issuer := strings.TrimSpace(*mcpIssuer)
	if issuer == "" {
		issuer = strings.TrimSpace(*publicOrigin)
	}
	if issuer == "" {
		issuer = "fleetops"
	}
	var rotationSink credentials.RotationSink
	if *mcpClientSecretRotationDir != "" {
		fileSink, sinkErr := credentials.NewFileRotationSink(*mcpClientSecretRotationDir)
		if sinkErr != nil {
			return fmt.Errorf("build client-secret rotation sink: %w", sinkErr)
		}
		rotationSink = fileSink
	}
	credentialService, err := credentials.New(credentials.Config{
		Store:                  store,
		Agents:                 agentService,
		Issuer:                 issuer,
		AccessTokenTTL:         *mcpAccessTokenTTL,
		ClientSecretOverlap:    *mcpClientSecretOverlap,
		ReminderWindow:         *mcpCredentialReminderWindow,
		MaxCredentialsPerAgent: *mcpMaxCredentialsPerAgent,
		RotationInterval:       *mcpClientSecretRotationInterval,
		Rotations:              rotationSink,
		Logger:                 logger,
	})
	if err != nil {
		return fmt.Errorf("build MCP credential service: %w", err)
	}
	// The MCP client configuration surface renders a paste-ready entry for one deployment. A
	// deployment with no browser-visible origin cannot name an endpoint an operator's client could
	// reach, so the surface stays unmounted instead of inventing one.
	var mcpClientConfigService app.MCPClientConfigService
	if strings.TrimSpace(*publicOrigin) != "" {
		clientConfigService, configErr := controlmcpclientcfg.New(controlmcpclientcfg.Config{
			Store: store,
			Contract: controlmcpclientcfg.Contract{
				Endpoint: strings.TrimSuffix(strings.TrimSpace(*publicOrigin), "/") + "/mcp",
				Issuer:   issuer,
				Version:  string(contract.MCPProtocolRevisionX2026X07X28),
				Scopes:   []string{"mcp.read", "nodes.read", "tasks.read"},
			},
			Denials: service,
			Logger:  logger,
		})
		if configErr != nil {
			return fmt.Errorf("build MCP client configuration service: %w", configErr)
		}
		mcpClientConfigService = clientConfigService
	} else {
		logger.Warn("MCP client configuration surface disabled: no --public-origin is configured")
	}
	if *mcpCredentialReminderInterval > 0 {
		go runCredentialReminderLoop(ctx, credentialService, *mcpCredentialReminderInterval, *mcpCredentialReminderWindow, logger)
	}
	if rotationSink != nil && *mcpClientSecretRotationCheck > 0 {
		go runCredentialRotationLoop(ctx, credentialService, *mcpClientSecretRotationCheck, logger)
	}
	skillsRoot := strings.TrimSpace(*skillsInstallRoot)
	if skillsRoot == "" {
		skillsRoot = filepath.Join(absoluteDataDir, "skills")
	}
	trustedSkillSources, err := controlskills.ParseGitHubTrustedSources(*skillsGitHubSources)
	if err != nil {
		return fmt.Errorf("parse trusted skill sources: %w", err)
	}
	skillService, err := controlskills.New(controlskills.Config{
		Store: store, AuditTx: auditService, Denials: service, InstallRoot: skillsRoot,
		GitHub: controlskills.GitHubConfig{BaseURL: *skillsGitHubBaseURL, Trusted: trustedSkillSources},
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("build skill service: %w", err)
	}

	// The MCP export service consumes the #44 snapshot, #45 redaction and #47 durable job
	// services. It keeps only the preauthorization policy and the MCP projection; quotas,
	// temporary storage, restart recovery and cleanup stay in #47.
	mcpExportService, err := mcpexport.New(mcpexport.Config{
		Jobs:           exportService,
		Tasks:          store.Tasks(),
		Agents:         store.Agents(),
		Users:          store.Users(),
		Nodes:          store.Nodes(),
		NodeGroups:     store.NodeGroups(),
		Grants:         store,
		Snapshots:      evidenceService,
		Logs:           logService,
		Auditor:        auditService,
		Denials:        service,
		ExpiryNotifier: exportPreauthorizationNotifier,
		ReminderWindow: *mcpExportReminderWindow,
		ResolveActor: func(ctx context.Context, actor app.Actor) (app.Actor, error) {
			if actor.Principal.Kind == contract.PrincipalKindAgent {
				return agentService.ResolveAgentActor(ctx, actor.Principal.ID)
			}
			return actor, nil
		},
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("build MCP export service: %w", err)
	}
	if exportPreauthorizationNotifier != nil && *mcpExportReminderInterval > 0 {
		go runExportPreauthorizationReminderLoop(ctx, mcpExportService,
			*mcpExportReminderInterval, logger)
	}

	rateLimiter, err := ratelimit.New(ratelimit.Config{
		Preset:      ratelimit.Preset(*mcpRatePreset),
		Read:        ratelimit.Limits{PerMinute: *mcpRateReadRPM, Burst: *mcpRateReadBurst},
		Write:       ratelimit.Limits{PerMinute: *mcpRateWriteRPM, Burst: *mcpRateWriteBurst},
		GlobalRead:  ratelimit.Limits{PerMinute: *mcpRateGlobalReadRPM, Burst: *mcpRateGlobalReadBurst},
		GlobalWrite: ratelimit.Limits{PerMinute: *mcpRateGlobalWriteRPM, Burst: *mcpRateGlobalWriteBurst},
		SystemRead:  ratelimit.Limits{PerMinute: *mcpRateSystemReadRPM, Burst: *mcpRateSystemReadBurst},
		SystemWrite: ratelimit.Limits{PerMinute: *mcpRateSystemWriteRPM, Burst: *mcpRateSystemWriteBurst},
		MaxBuckets:  *mcpRateMaxBuckets,
	})
	if err != nil {
		return fmt.Errorf("build MCP rate limiter: %w", err)
	}
	mcpHandler, err := mcpapi.New(mcpapi.Config{
		Nodes:          nodeService,
		Tasks:          taskService,
		MetricGroups:   heartbeats,
		Metrics:        mcpapi.MetricReader{History: telemetry.History{Source: store}},
		Telemetry:      heartbeats,
		ResourceGraph:  resourceGraphService,
		Policies:       policyService,
		Drift:          driftService,
		Logs:           logService,
		Plans:          taskService,
		TaskEvents:     taskEvents,
		Operations:     operationsService,
		Skills:         skillService,
		Exports:        mcpExportService,
		Sessions:       service,
		AgentAuth:      agentService,
		BearerAuth:     credentialService,
		RateLimiter:    rateLimiter,
		Denials:        service,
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
		AgentRefresh: agentService.ResolveAgentActor,
		Logger:       logger,
	})
	if err != nil {
		return fmt.Errorf("build MCP transport: %w", err)
	}
	applicationServices := app.Services{
		Nodes:             nodeService,
		NodeGroups:        nodeService,
		Agents:            agentService,
		Telemetry:         heartbeats,
		Discovery:         discoveryService,
		Drift:             driftService,
		Watchtower:        watchtowerService,
		Packages:          packageService,
		Logs:              logService,
		Heartbeat:         heartbeats,
		Policies:          policyService,
		AgentConfig:       policyService,
		Tasks:             taskService,
		Plans:             taskService,
		ResourceGraph:     resourceGraphService,
		Audit:             auditService,
		EvidenceSnapshots: evidenceService,
		EvidenceRedaction: evidenceService,
		Exports:           exportService,
		LegalHold:         exportService,
		ExportMaintenance: exportService,
		Skills:            skillService,
		EvidenceExports:   mcpExportService,
		MCPClientConfigs:  mcpClientConfigService,
	}
	if applicationServices.Packages == nil {
		return errors.New("package update service is not wired into the application services")
	}
	if notificationService != nil {
		applicationServices.Notify = notificationService
	}
	if healthcheckService != nil {
		applicationServices.Healthchecks = healthcheckService
	}
	apiHandler, err := httpapi.New(service, service, service, httpapi.Config{
		Services:      applicationServices,
		PublicOrigin:  *publicOrigin,
		SecureCookies: *secureCookies,
		WebDir:        *webDir,
		// The frozen telemetry contract bounds one report at 1 MiB. A smaller generic
		// body cap would reject a valid metric batch before the service sees it.
		MaxBodyBytes:     1 << 20,
		Logger:           logger,
		Nodes:            nodeService,
		Agents:           agentService,
		AgentAuth:        agentService,
		AgentRefresh:     agentService.ResolveAgentActor,
		ClaimShutdown:    ctx.Done(),
		Telemetry:        heartbeats,
		Discovery:        discoveryService,
		Logs:             logService,
		Heartbeat:        heartbeats,
		Policies:         policyService,
		AgentConfig:      policyService,
		Tasks:            taskService,
		Plans:            taskService,
		TaskEngine:       taskService,
		MCP:              mcpHandler,
		Credentials:      credentialService,
		MCPClientConfigs: mcpClientConfigService,
		Denials:          service,
		// The write-freeze marker is the same durable file the workflow writes and removes.
		WriteFreezeFile: writeFreezePath,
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

// runCredentialRotationLoop calls the timed automatic rotation pass until the process stops.
func runCredentialRotationLoop(ctx context.Context, service *credentials.Service, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			rotated, err := service.AutoRotateDue(ctx, now.UTC())
			if err != nil {
				logger.Warn("credential rotation pass failed", "error", err)
				continue
			}
			if rotated > 0 {
				logger.Info("credentials rotated automatically", "count", rotated)
			}
		}
	}
}

// runExportPreauthorizationReminderLoop emits due preauthorization expiry reminders until the
// process stops. The first pass runs immediately so a short-lived grant is not missed while
// waiting for the first ticker interval.
func runExportPreauthorizationReminderLoop(ctx context.Context, service *mcpexport.Service,
	interval time.Duration, logger *slog.Logger) {
	run := func(now time.Time) {
		report, err := service.SweepPreauthorizationReminders(ctx, now.UTC())
		if err != nil {
			logger.Warn("export preauthorization reminder pass failed", "error", err)
			return
		}
		if report.Reminded > 0 || report.Failed > 0 {
			logger.Info("export preauthorization expiry reminders emitted",
				"reminded", report.Reminded, "failed", report.Failed, "due", report.Due)
		}
	}
	run(time.Now())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			run(now)
		}
	}
}

// runCredentialReminderLoop emits expiry warnings until the process stops.
func runCredentialReminderLoop(ctx context.Context, service *credentials.Service, interval, window time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			reminded, err := service.RemindExpiring(ctx, now.UTC())
			if err != nil {
				logger.Warn("credential reminder pass failed", "error", err)
				continue
			}
			if reminded > 0 {
				logger.Info("credential expiry reminders emitted", "count", reminded, "window", window.String())
			}
		}
	}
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
			if result.Observed > 0 || result.Queued > 0 || result.Delivered > 0 || result.PrunedSeen > 0 {
				logger.Info("notification pass",
					slog.Int("scanned", result.Scanned),
					slog.Int("observed", result.Observed),
					slog.Int("queued", result.Queued),
					slog.Int("delivered", result.Delivered),
					slog.Int("pruned_seen", result.PrunedSeen))
			}
		}
	}
}

// runHealthcheckLoop reconciles disabled nodes and delivers due check-ins until the process stops.
//
// A check-in failure is recorded on the ping row and the binding by the service and is
// deliberately not fatal: an external outage must not stop the Control Plane from accepting work.
func runHealthcheckLoop(ctx context.Context, service *healthchecks.Service, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			result, err := service.Process(ctx, now.UTC())
			if err != nil {
				logger.Warn("healthcheck pass failed", slog.String("error", err.Error()))
				continue
			}
			if result.BindingsChecked > 0 || result.PendingExpired > 0 || result.Delivered > 0 ||
				result.Failed > 0 || result.Paused > 0 || result.Unbound > 0 {
				logger.Info("healthcheck pass",
					slog.Int("bindings_checked", result.BindingsChecked),
					slog.Int("paused", result.Paused),
					slog.Int("unbound", result.Unbound),
					slog.Int("pending_expired", result.PendingExpired),
					slog.Int("delivered", result.Delivered),
					slog.Int("retried", result.Retried),
					slog.Int("failed", result.Failed),
					slog.Int("alerts", result.Alerts))
			}
		}
	}
}

// resticOperationReport is the machine-readable result of the one-shot init/check commands.
type resticOperationReport struct {
	Operation          string `json:"operation"`
	Status             string `json:"status"`
	Backend            string `json:"backend,omitempty"`
	Repository         string `json:"repository,omitempty"`
	AlreadyInitialized bool   `json:"already_initialized,omitempty"`
	DurationMS         int64  `json:"duration_ms"`
	ErrorCode          string `json:"error_code,omitempty"`
}

// anyResticOptionSet reports whether the operator configured any restic value without naming a
// backend. Ignoring those flags would silently disable the off-host copy they asked for.
func anyResticOptionSet(values ...string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}
