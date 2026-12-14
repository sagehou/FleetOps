// Command fleetops-helper is the restricted privileged helper (Issue #52).
//
// It is a separate program from the Agent, started by its own root-owned systemd unit. It
// listens on a Unix socket and serves one closed catalogue of typed lifecycle operations:
// container start/stop/restart and systemd unit start/stop/restart. It never accepts a
// command, an argv slice, a path, an environment variable or a shell, and it refuses every
// call it cannot authenticate, authorize, bind to an approved plan or record in its own audit
// journal.
//
// The Agent stays unprivileged. Starting this helper does not grant the Agent anything: it
// grants the *helper* the ability to perform the catalogued operations on behalf of the one
// Agent identity the operator pinned.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/docker"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/host/execrun"
	"github.com/sagehou/FleetOps/internal/host/systemd"
	"github.com/sagehou/FleetOps/internal/i18n"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/logging"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/node"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

const serviceName = "fleetops-helper"

// Defaults that match the packaged systemd unit and docs/PRIVILEGED-HELPER.md.
const (
	defaultSocketPath    = "/run/fleetops-helper/helper.sock"
	defaultAuditLog      = "/var/log/fleetops-helper/audit.jsonl"
	defaultSystemdUnits  = 64
	defaultAuditMaxBytes = helper.DefaultJournalMaxBytes
	maxPinnedKeys        = 8
	maxAgentKeyFileBytes = 64 << 10
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).
			Error("helper exited with error", slog.String("service", serviceName), slog.Any("error", err))
		os.Exit(1)
	}
}

// options is the validated command-line configuration.
type options struct {
	socketPath        string
	socketMode        uint32
	socketGroup       string
	agentUIDs         []uint32
	agentID           string
	nodeID            string
	agentKeyFile      string
	allowedUnits      []string
	allowedContainers []string
	deniedUnits       []string
	deniedContainers  []string
	auditLog          string
	auditMaxBytes     int64
	requestTimeout    time.Duration
	operationTimeout  time.Duration
	maxConcurrent     int
	dockerSocket      string
	systemctlBinary   string
	systemdLimit      int
	check             bool
}

// run is the testable entrypoint.
func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(serviceName, flag.ContinueOnError)
	fs.SetOutput(stdout)
	showVersion := fs.Bool("version", false, "print build information as JSON and exit")
	check := fs.Bool("check", false, "validate the configuration and exit without listening")
	socketPath := fs.String("socket", defaultSocketPath, "Unix socket the helper listens on")
	socketMode := fs.String("socket-mode", "0660", "octal mode of the helper socket")
	socketGroup := fs.String("socket-group", "",
		"group that receives access to the socket, for example fleetops-agent; empty keeps the helper's group")
	agentUID := fs.String("agent-uid", "",
		"comma-separated uids allowed to call the helper; this is the FleetOps Agent service account")
	agentID := fs.String("agent-id", "", "the one Agent identity this helper serves")
	nodeID := fs.String("node-id", "", "the node the served Agent is enrolled for")
	agentKeyFile := fs.String("agent-key-file", "",
		"file of base64url ML-DSA-65 public keys the Agent may sign with, one per line; "+
			"list the overlapping keys during a rotation and remove the old one afterwards")
	allowedUnits := fs.String("allow-unit", "",
		"comma-separated systemd unit globs the helper may mutate; empty disables unit operations")
	allowedContainers := fs.String("allow-container", "",
		"comma-separated container name globs the helper may mutate; empty disables container operations")
	deniedUnits := fs.String("deny-unit", "", "additional protected systemd unit names")
	deniedContainers := fs.String("deny-container", "", "additional protected container names")
	auditLog := fs.String("audit-log", defaultAuditLog, "append-only JSONL audit journal")
	auditMaxBytes := fs.Int64("audit-max-bytes", defaultAuditMaxBytes, "maximum size of one journal file")
	requestTimeout := fs.Duration("request-timeout", helper.DefaultRequestTimeout,
		"maximum time to read one request")
	operationTimeout := fs.Duration("operation-timeout", helper.DefaultOperationTimeout,
		"maximum duration of one host operation")
	maxConcurrent := fs.Int("max-concurrent", helper.DefaultMaxConcurrent,
		"maximum simultaneous host operations")
	dockerSocket := fs.String("docker-socket", docker.DefaultSocketPath,
		"Docker Engine socket the helper uses; point it at a restricted proxy when one is deployed")
	systemctlBinary := fs.String("systemctl", systemd.DefaultSystemctl,
		"systemctl program the helper runs with a fixed argv")
	systemdLimit := fs.Int("systemd-limit", defaultSystemdUnits, "maximum registered unit scope size")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *showVersion {
		return i18n.WriteJSON(stdout, buildinfo.Current())
	}

	mode, err := parseSocketMode(*socketMode)
	if err != nil {
		return err
	}
	uids, err := parseUIDs(*agentUID)
	if err != nil {
		return err
	}
	opts := options{
		socketPath:        strings.TrimSpace(*socketPath),
		socketMode:        mode,
		socketGroup:       strings.TrimSpace(*socketGroup),
		agentUIDs:         uids,
		agentID:           strings.TrimSpace(*agentID),
		nodeID:            strings.TrimSpace(*nodeID),
		agentKeyFile:      strings.TrimSpace(*agentKeyFile),
		allowedUnits:      splitList(*allowedUnits),
		allowedContainers: splitList(*allowedContainers),
		deniedUnits:       splitList(*deniedUnits),
		deniedContainers:  splitList(*deniedContainers),
		auditLog:          strings.TrimSpace(*auditLog),
		auditMaxBytes:     *auditMaxBytes,
		requestTimeout:    *requestTimeout,
		operationTimeout:  *operationTimeout,
		maxConcurrent:     *maxConcurrent,
		dockerSocket:      strings.TrimSpace(*dockerSocket),
		systemctlBinary:   strings.TrimSpace(*systemctlBinary),
		systemdLimit:      *systemdLimit,
		check:             *check,
	}
	if err := opts.validate(); err != nil {
		return err
	}
	logger, err := newLogger()
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		// Not fatal: an unprivileged helper simply cannot perform the host calls and reports
		// the refusal. It is called out because a helper that "runs" without privilege looks
		// healthy while every operation fails.
		logger.Warn("helper is not running as root; privileged operations will be refused by the host")
	}

	keySource, err := newKeyFileSource(opts.agentKeyFile)
	if err != nil {
		return err
	}
	keys, err := keySource.Keys()
	if err != nil {
		return err
	}
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: opts.auditLog, MaxBytes: opts.auditMaxBytes})
	if err != nil {
		return err
	}
	defer func() { _ = journal.Close() }()

	host, err := buildHost(opts)
	if err != nil {
		return err
	}
	server, err := helper.New(helper.Config{
		SocketPath:        opts.socketPath,
		SocketMode:        os.FileMode(opts.socketMode),
		SocketGroup:       opts.socketGroup,
		AllowedUIDs:       opts.agentUIDs,
		AgentID:           opts.agentID,
		NodeID:            opts.nodeID,
		Keys:              keys,
		KeySource:         keySource.Keys,
		AllowedUnits:      opts.allowedUnits,
		AllowedContainers: opts.allowedContainers,
		DeniedUnits:       opts.deniedUnits,
		DeniedContainers:  opts.deniedContainers,
		Host:              host,
		Audit:             journal,
		RequestTimeout:    opts.requestTimeout,
		OperationTimeout:  opts.operationTimeout,
		MaxConcurrent:     opts.maxConcurrent,
		Logger:            logger,
		Version:           buildinfo.Current().Version,
	})
	if err != nil {
		return err
	}

	report := checkReport{
		Socket:       opts.socketPath,
		AgentID:      opts.agentID,
		NodeID:       opts.nodeID,
		AuditLog:     opts.auditLog,
		Capabilities: server.Capabilities(),
	}
	for _, key := range keys {
		report.KeyFingerprints = append(report.KeyFingerprints, key.Fingerprint)
	}
	if len(report.Capabilities) == 0 {
		return errors.New("helper: no catalogued operation is enabled; register -allow-unit or -allow-container")
	}
	if opts.check {
		if err := json.NewEncoder(stdout).Encode(report); err != nil {
			return fmt.Errorf("write the check report: %w", err)
		}
		return nil
	}

	if err := server.Listen(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("helper listening",
		slog.String("socket", opts.socketPath),
		slog.String("agent_id", opts.agentID),
		slog.String("node_id", opts.nodeID),
		slog.Int("capabilities", len(report.Capabilities)))
	if err := server.Serve(ctx); err != nil {
		return err
	}
	_ = server.Close()
	logger.Info("helper stopped", slog.String("reason", "signal received"))
	return nil
}

// validate rejects configurations that would leave the helper unable to serve or unsafe.
func (o options) validate() error {
	switch {
	case o.socketPath == "":
		return errors.New("a socket path is required")
	case len(o.agentUIDs) == 0:
		return errors.New("at least one -agent-uid is required")
	case o.agentID == "":
		return errors.New("an -agent-id is required")
	case o.nodeID == "":
		return errors.New("a -node-id is required")
	case o.agentKeyFile == "":
		return errors.New("an -agent-key-file is required; the helper never trusts a key a caller supplies")
	case o.auditLog == "":
		return errors.New("an -audit-log path is required")
	}
	if o.socketMode&0o007 != 0 {
		return fmt.Errorf("socket mode %#o would allow other users to connect", o.socketMode)
	}
	if len(o.allowedUnits) == 0 && len(o.allowedContainers) == 0 {
		return errors.New("no operation is enabled: register -allow-unit or -allow-container")
	}
	if o.requestTimeout <= 0 {
		return errors.New("the request timeout must be positive")
	}
	if o.operationTimeout <= 0 || o.operationTimeout > helper.MaxOperationTimeout {
		return fmt.Errorf("the operation timeout must be between 1s and %s", helper.MaxOperationTimeout)
	}
	if o.maxConcurrent < 1 || o.maxConcurrent > 64 {
		return fmt.Errorf("max concurrent operations must be between 1 and 64, got %d", o.maxConcurrent)
	}
	if o.auditMaxBytes < 64<<10 {
		return fmt.Errorf("the audit journal bound must be at least %d bytes", 64<<10)
	}
	if o.systemdLimit < 1 || o.systemdLimit > systemd.MaxLimit {
		return fmt.Errorf("the systemd scope limit must be between 1 and %d", systemd.MaxLimit)
	}
	if o.dockerSocket == "" {
		return errors.New("a Docker socket path is required to enable container operations")
	}
	if o.systemctlBinary == "" {
		return errors.New("a systemctl program is required to enable unit operations")
	}
	return nil
}

// buildHost builds the fixed adapters the helper executes through.
func buildHost(opts options) (*node.Host, error) {
	config := node.Config{}
	if len(opts.allowedContainers) > 0 {
		containers, err := docker.NewLifecycle(docker.Config{SocketPath: opts.dockerSocket})
		if err != nil {
			return nil, fmt.Errorf("build the container adapter: %w", err)
		}
		observer, err := docker.NewRuntime(docker.Config{SocketPath: opts.dockerSocket})
		if err != nil {
			return nil, fmt.Errorf("build the container observer: %w", err)
		}
		config.Containers = containers
		config.Docker = observer
	}
	if len(opts.allowedUnits) > 0 {
		runner, err := execrun.New(opts.systemctlBinary)
		if err != nil {
			return nil, fmt.Errorf("build the systemctl runner: %w", err)
		}
		units, err := systemd.NewLifecycle(systemd.Config{
			Runner:   runner,
			Patterns: opts.allowedUnits,
			Limit:    opts.systemdLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("build the systemd adapter: %w", err)
		}
		analyzeRunner, err := execrun.New(systemd.DefaultAnalyzeBinary)
		if err != nil {
			return nil, fmt.Errorf("build the systemd-analyze runner: %w", err)
		}
		dropins, err := systemd.NewDropinStore(systemd.DropinConfig{
			Reader:   units.Reader(),
			Verifier: &systemd.AnalyzeVerifier{Runner: analyzeRunner},
		})
		if err != nil {
			return nil, fmt.Errorf("build the systemd drop-in store: %w", err)
		}
		config.Units = units
		config.Dropins = dropins
	}
	return node.New(config)
}

// keyFileSource keeps the pinned keys in step with the root-owned file.
//
// The file is re-read when its modification time or size changes, so revoking a key (removing it
// from the file) takes effect on the very next helper call instead of at the next restart. A read
// failure denies every call: the helper must not fall back to a key set it can no longer trust.
type keyFileSource struct {
	path string

	mu      sync.Mutex
	modTime time.Time
	size    int64
	keys    []helper.TrustedKey
}

// newKeyFileSource builds the source and refuses an unusable file at start-up.
func newKeyFileSource(path string) (*keyFileSource, error) {
	source := &keyFileSource{path: path}
	if _, err := source.Keys(); err != nil {
		return nil, err
	}
	return source, nil
}

// Keys returns the currently pinned keys, reloading them when the file changed.
func (s *keyFileSource) Keys() ([]helper.TrustedKey, error) {
	info, err := os.Stat(s.path)
	if err != nil {
		return nil, fmt.Errorf("inspect the pinned agent key file: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys != nil && info.ModTime().Equal(s.modTime) && info.Size() == s.size {
		return append([]helper.TrustedKey(nil), s.keys...), nil
	}
	keys, err := loadPinnedKeys(s.path)
	if err != nil {
		return nil, err
	}
	s.keys, s.modTime, s.size = keys, info.ModTime(), info.Size()
	return append([]helper.TrustedKey(nil), s.keys...), nil
}

// loadPinnedKeys reads the pinned Agent public keys.
//
// The file is operator-installed and root-owned; the helper never accepts a key from a
// request. Multiple keys are allowed so a rotation can publish the new key before the old one
// is removed, and an empty file is refused because it would make the helper unusable.
func loadPinnedKeys(path string) ([]helper.TrustedKey, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open the pinned agent key file: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect the pinned agent key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("pinned agent key file %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("pinned agent key file %s is world-writable", path)
	}
	keys := make([]helper.TrustedKey, 0, 1)
	scanner := bufio.NewScanner(io.LimitReader(file, maxAgentKeyFileBytes))
	scanner.Buffer(make([]byte, 0, 8192), maxAgentKeyFileBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(keys) >= maxPinnedKeys {
			return nil, fmt.Errorf("at most %d pinned agent keys may be configured", maxPinnedKeys)
		}
		publicKey, fingerprint, parseErr := identity.ParsePublicKeyBase64(identity.AlgorithmMLDSA65, line)
		if parseErr != nil {
			return nil, fmt.Errorf("pinned agent key is not an ML-DSA-65 public key: %w", parseErr)
		}
		keys = append(keys, helper.TrustedKey{Fingerprint: fingerprint, PublicKey: publicKey})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the pinned agent key file: %w", err)
	}
	if len(keys) == 0 {
		return nil, errors.New("the pinned agent key file holds no key")
	}
	return keys, nil
}

// checkReport is the JSON document printed by -check.
type checkReport struct {
	Socket          string                `json:"socket"`
	AgentID         string                `json:"agent_id"`
	NodeID          string                `json:"node_id"`
	AuditLog        string                `json:"audit_log"`
	KeyFingerprints []string              `json:"key_fingerprints"`
	Capabilities    []protocol.Capability `json:"capabilities"`
}

// parseSocketMode parses the octal socket mode flag.
func parseSocketMode(value string) (uint32, error) {
	trimmed := strings.TrimSpace(value)
	parsed, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("parse the socket mode %q as an octal mode: %w", value, err)
	}
	return uint32(parsed), nil
}

// parseUIDs parses the comma-separated caller uid list.
func parseUIDs(value string) ([]uint32, error) {
	uids := make([]uint32, 0, 1)
	for _, part := range strings.Split(value, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		parsed, err := strconv.ParseUint(trimmed, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse the caller uid %q: %w", trimmed, err)
		}
		uids = append(uids, uint32(parsed))
	}
	return uids, nil
}

// splitList parses a comma-separated flag value.
func splitList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	items := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		items = append(items, trimmed)
	}
	return items
}

// newLogger builds the structured logger.
func newLogger() (*slog.Logger, error) {
	handler, err := logging.NewHandler(logging.FormatJSON, os.Stdout)
	if err != nil {
		return nil, err
	}
	return slog.New(handler).With(slog.String("service", serviceName)), nil
}
