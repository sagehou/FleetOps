package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/host/systemd"
	"github.com/sagehou/FleetOps/internal/identity"
	helperclient "github.com/sagehou/FleetOps/internal/privileged/client"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/node"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// Only the systemctl process is simulated. The unit starts inactive and the
// executor must observe it again after a single audited, fixed-argv restart.
type taskSystemctl struct {
	mu       sync.Mutex
	audit    helper.MemoryAudit
	restarts int
	readBack bool
}

func (s *taskSystemctl) Run(_ context.Context, argv []string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case slices.Equal(argv, []string{"list-units", "--all", "--no-legend", "--plain", "--", "nginx.service"}):
		return []byte("nginx.service\n"), nil
	case len(argv) == 6 && slices.Equal(argv[:3], []string{"show", "--no-pager", "--timestamp=us+utc"}) &&
		strings.HasPrefix(argv[3], "--property=") && argv[4] == "--" && argv[5] == "nginx.service":
		if s.restarts == 0 {
			return []byte("Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n"), nil
		}
		s.readBack = true
		return []byte("Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"), nil
	case slices.Equal(argv, []string{"restart", "--no-ask-password", "--", "nginx.service"}):
		s.restarts++
		records := s.audit.Records()
		if len(records) == 0 || records[len(records)-1].Phase != "accepted" {
			return nil, errors.New("restart without prior helper acceptance")
		}
		return nil, nil
	default:
		return nil, errors.New("unexpected systemctl arguments")
	}
}

func (s *taskSystemctl) requireIdle(c *caseRecorder) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Require(s.restarts == 0 && len(s.audit.Records()) == 1, "denied poll reached the helper after handshake")
}

func (s *taskSystemctl) requireRestart(c *caseRecorder, agentID, nodeID, taskID, fingerprint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := s.audit.Records()
	c.Require(len(records) == 3, "expected handshake and two helper audit phases, got %d", len(records))
	accepted, result := records[1], records[2]
	c.Require(accepted.Phase == "accepted" && result.Phase == "result" &&
		accepted.RequestID != "" && accepted.RequestID == result.RequestID &&
		accepted.StepID != "" && accepted.StepID == result.StepID, "unmatched helper audit phases")
	for _, record := range records[1:] {
		c.Require(record.Outcome == protocol.StatusOK && record.TaskID == taskID &&
			record.AgentID == agentID && record.NodeID == nodeID && record.PlanFingerprint == fingerprint &&
			record.PlanBindingDigest != "" && record.Operation == domain.OperationSystemdRestart &&
			record.ResourceID == resourceid.Unit(nodeID, "nginx.service"),
			"helper %s binding or outcome mismatch, reason=%s", record.Phase, record.ReasonCode)
	}
	c.Require(s.restarts == 1 && s.readBack, "restart calls=%d, post-operation readback=%t", s.restarts, s.readBack)
	c.Step("restricted helper recorded acceptance before one fixed systemctl restart and a matching result; Agent observed active state")
}

func taskHelperExecutor(ctx context.Context, t *testing.T, c *caseRecorder, dataDir, agentID, nodeID string, key identity.KeyPair) (agent.TaskExecutor, *taskSystemctl) {
	t.Helper()
	runner := &taskSystemctl{}
	scope := adapters.UnitScope{Patterns: []string{"nginx.service"}, Limit: 1}
	lifecycle, err := systemd.NewLifecycle(systemd.Config{
		Runner:     runner,
		Patterns:   scope.Patterns,
		Limit:      scope.Limit,
		RuntimeDir: t.TempDir(),
	})
	c.NoError(err, "configure scoped systemd lifecycle")
	host, err := node.New(node.Config{Units: lifecycle})
	c.NoError(err, "configure restricted helper host")
	// Unix socket paths have a short platform limit.
	dir, err := os.MkdirTemp("", "fleet-task-")
	c.NoError(err, "create private helper socket directory")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "helper.sock")
	server, err := helper.New(helper.Config{
		SocketPath:       socket,
		AllowedUIDs:      []uint32{uint32(os.Getuid())},
		AgentID:          agentID,
		NodeID:           nodeID,
		Keys:             []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits:     scope.Patterns,
		Host:             host,
		Audit:            &runner.audit,
		RequestTimeout:   5 * time.Second,
		OperationTimeout: 3 * time.Second,
	})
	c.NoError(err, "configure restricted helper")
	c.NoError(server.Listen(), "listen on temporary helper socket")
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveCtx) }()
	t.Cleanup(func() {
		cancel()
		_ = server.Close()
		if err := <-done; err != nil {
			t.Errorf("serve restricted helper: %v", err)
		}
	})
	client, err := helperclient.New(helperclient.Config{
		SocketPath: socket,
		AgentID:    agentID,
		NodeID:     nodeID,
		Keys:       identity.NewFileStore(dataDir).Load,
		Timeout:    5 * time.Second,
	})
	c.NoError(err, "configure enrolled helper client")
	description, err := client.Describe(ctx)
	c.NoError(err, "authenticate helper handshake")
	c.Require(slices.ContainsFunc(description.Capabilities, func(capability protocol.Capability) bool {
		return capability.Operation == domain.OperationSystemdRestart
	}), "helper did not advertise unit restart")
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID:           nodeID,
		Systemd:          lifecycle.Reader(),
		SystemdLifecycle: client,
		SystemdScope:     scope,
	})
	c.NoError(err, "create controlled operation executor")
	return executor, runner
}
