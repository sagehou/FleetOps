package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/harness/topology"
)

// TestCrossModuleVerticalSlice is the Issue #16 acceptance: one workflow composes the
// modules from an empty database through the real product binaries.
//
// Every assertion observes a committed state through SQLite, REST or the mock Gotify
// endpoint. The only waits are bounded polls for an asynchronous effect, and each poll
// names the predicate that must become true; a fixed sleep is never used as evidence.
func TestCrossModuleVerticalSlice(t *testing.T) {
	c := newCase(t, "cross-module-vertical-slice", "e2e", "#16", "",
		"empty SQLite -> setup/owner -> login+MFA -> node -> bootstrap -> real Agent enroll -> heartbeat/inventory/metrics -> policy -> event -> Gotify -> REST readback")

	binaries := binariesDir()
	if binaries == "" {
		// `go test ./...` also reaches this package. The vertical acceptance needs the
		// three real binaries, so it is skipped there and runs under `make integration`,
		// which builds them and sets the environment variable.
		c.Skip("the vertical acceptance needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}

	ctx, cancel := timeoutContext(t, 4*time.Minute)
	defer cancel()

	report := newAcceptanceReport()
	var topo *topology.Topology
	fail := func(format string, args ...any) {
		message := fmt.Sprintf(format, args...)
		if topo != nil {
			message += componentTails(topo)
		}
		report.Status = "failed"
		report.Failure = message
		c.Fail("%s", message)
	}
	defer func() {
		if report.Status == "" {
			report.Status = "failed"
			report.Failure = "case stopped before its final assertion"
		}
		path := filepath.Join(shared.dir, "acceptance", "report.md")
		if err := report.write(path); err != nil {
			t.Logf("write acceptance report: %v", err)
		} else {
			c.Detail("acceptanceReport", path)
		}
		if err := writeAcceptanceJSON(filepath.Join(shared.dir, "acceptance", "report.json"), report); err != nil {
			t.Logf("write acceptance JSON: %v", err)
		}
	}()

	// --- versions -------------------------------------------------------------
	versionStart := time.Now()
	for _, name := range []string{"fleetops-controlplane", "fleetops-agent", "fleetopsctl"} {
		document, err := binaryVersion(ctx, filepath.Join(binaries, name))
		if err != nil {
			fail("read %s version: %v", name, err)
		}
		report.Versions[name] = document
	}
	report.step("recorded the three product versions", "each binary answered -version with JSON", versionStart)
	c.Step("recorded versions for controlplane, agent and fleetopsctl")

	// --- topology and Control Plane ------------------------------------------
	topologyStart := time.Now()
	topo = startTopology(ctx, t, topology.Options{BinariesDir: binaries})
	gotifyTokenFile, err := topo.GotifyTokenFile()
	if err != nil {
		fail("prepare the Gotify token file: %v", err)
	}
	topo.AppendControlPlaneArgs(
		"-secure-cookies=false",
		"-gotify-url", topo.Gotify.URL(),
		"-gotify-token-file", gotifyTokenFile,
		"-allow-insecure-gotify",
		"-notification-interval", "1s",
		"-heartbeat-hint", "15s",
		"-liveness-interval", "5s",
	)
	if err := topo.StartControlPlane(ctx); err != nil {
		fail("start the real Control Plane: %v", err)
	}
	cpURL := topo.ControlPlaneURL()
	if err := waitForHTTPStatus(ctx, cpURL+"/api/v1/health/live", 30*time.Second); err != nil {
		fail("Control Plane did not become live: %v", err)
	}
	report.step("started the real Control Plane on an empty data directory",
		cpURL+"/api/v1/health/live answered 200", topologyStart)
	c.Step("Control Plane live at %s", cpURL)

	// --- first-run setup and native login ------------------------------------
	authStart := time.Now()
	tokenPath := bootstrap.SetupTokenPath(topo.ControlPlaneDataDir())
	var setupToken string
	if err := topology.WaitFor(ctx, 10*time.Second, func() bool {
		raw, readErr := os.ReadFile(tokenPath)
		setupToken = strings.TrimSpace(string(raw))
		return readErr == nil && setupToken != ""
	}); err != nil {
		fail("read the one-time setup token at %s: %v", tokenPath, err)
	}
	shared.report.Redactor().Register(setupToken)

	browser, err := newAcceptanceBrowser(cpURL)
	if err != nil {
		fail("create the browser client: %v", err)
	}
	status, raw, err := browser.do(ctx, "GET", "/api/v1/auth/setup/status", nil, "")
	if err != nil || status != 200 {
		fail("read setup status: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var setupStatus generated.SetupStatus
	if !decodeAcceptance(c, raw, &setupStatus, "setup status") {
		return
	}
	if !setupStatus.SetupRequired || setupStatus.Initialized {
		fail("fresh instance reported setup_required=%v initialized=%v", setupStatus.SetupRequired, setupStatus.Initialized)
	}

	const username = "owner"
	const ownerPass = "HarnessOwnerPassphrase2026"
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/setup/begin", generated.SetupBeginRequest{
		SetupToken:  setupToken,
		Username:    username,
		DisplayName: "Harness Owner",
		Password:    ownerPass,
	}, "")
	if err != nil || status != 200 {
		fail("begin setup: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var begin generated.SetupBeginResult
	if !decodeAcceptance(c, raw, &begin, "setup begin") {
		return
	}
	if begin.TOTPSecret == "" {
		fail("setup begin returned no TOTP secret")
	}
	code, err := totpCode(begin.TOTPSecret)
	if err != nil {
		fail("compute setup TOTP: %v", err)
	}
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/setup/complete", generated.SetupCompleteRequest{
		SetupID: begin.SetupID, TOTPCode: code,
	}, "")
	if err != nil || status != 200 {
		fail("complete setup: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var complete generated.SetupCompleteResult
	if !decodeAcceptance(c, raw, &complete, "setup complete") {
		return
	}
	if len(complete.RecoveryCodes) == 0 {
		fail("setup complete returned no recovery codes")
	}
	if complete.User.Role != generated.UserRoleOwner {
		fail("first user role = %q, want owner", complete.User.Role)
	}

	loginName := username
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/login", generated.LoginRequest{
		Username: &loginName,
		Password: ownerPass,
	}, "")
	if err != nil || status != 200 {
		fail("native login: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var login generated.LoginResult
	if !decodeAcceptance(c, raw, &login, "login") {
		return
	}
	if !login.MFARequired || login.ChallengeID == "" {
		fail("login did not require MFA: %+v", login)
	}
	recovery := complete.RecoveryCodes[0]
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/mfa/verify", generated.MFAVerifyRequest{
		ChallengeID: login.ChallengeID,
		Method:      generated.MFAMethodRecoveryCode,
		Code:        recovery,
	}, "")
	if err != nil || status != 200 {
		fail("complete MFA: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var session generated.AuthSession
	if !decodeAcceptance(c, raw, &session, "MFA session") {
		return
	}
	if session.CsrfToken == "" || session.User.ID == "" {
		fail("MFA response carried no session identity or CSRF token")
	}
	browser.csrf = session.CsrfToken
	report.step("created the first owner and logged in with native credentials plus MFA",
		"setup_required=false, owner session issued, OIDC not configured", authStart)
	c.Step("owner session issued after TOTP setup and recovery-code verification")

	// --- node, enrollment and policy -----------------------------------------
	resourceStart := time.Now()
	hostname := "harness-vps-1"
	status, raw, err = browser.do(ctx, "POST", "/api/v1/nodes", generated.NodeCreate{
		DisplayName: "harness-vps-1",
		Hostname:    &hostname,
		Tags:        []string{"acceptance"},
	}, "acceptance-node-create")
	if err != nil || status != 201 {
		fail("create node: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var node generated.Node
	if !decodeAcceptance(c, raw, &node, "node create") {
		return
	}
	if node.ID == "" || node.Status != generated.NodeStatusPending {
		fail("new node = %q status %q, want a pending draft", node.ID, node.Status)
	}

	status, raw, err = browser.do(ctx, "POST", "/api/v1/agents/enrollments", generated.EnrollmentCreate{
		NodeID:           node.ID,
		ExpiresInSeconds: 900,
	}, "acceptance-enrollment-create")
	if err != nil || status != 201 {
		fail("create enrollment: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var enrollment generated.EnrollmentCreated
	if !decodeAcceptance(c, raw, &enrollment, "enrollment create") {
		return
	}
	if enrollment.BootstrapToken == "" {
		fail("enrollment response carried no bootstrap token")
	}
	shared.report.Redactor().Register(enrollment.BootstrapToken)
	bootstrapPath := filepath.Join(topo.ScratchDir(), "bootstrap-token")
	if err := writeBootstrapToken(bootstrapPath, enrollment.BootstrapToken); err != nil {
		fail("write bootstrap token file: %v", err)
	}

	status, raw, err = browser.do(ctx, "POST", "/api/v1/collection-policies", generated.CollectionPolicyCreate{
		Name:       "acceptance-global",
		Scope:      generated.CollectionPolicyScopeGlobal,
		Categories: []generated.MetricCategory{generated.MetricCategoryBasic},
		Sampling: generated.SamplingPolicy{
			NormalSeconds: 10, AnomalySeconds: 5, SevereAnomalySeconds: 5,
		},
		Upload: generated.UploadPolicy{
			NormalSeconds: 60, AnomalySeconds: 60, SevereAnomalyInitialSeconds: 60,
		},
	}, "acceptance-policy-create")
	if err != nil || status != 201 {
		fail("create collection policy: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var policy generated.CollectionPolicy
	if !decodeAcceptance(c, raw, &policy, "policy create") {
		return
	}
	if policy.ID == "" || policy.Revision != 1 {
		fail("created policy = %q revision %d, want revision 1", policy.ID, policy.Revision)
	}
	report.step("created the pending node, one-time enrollment and global policy",
		fmt.Sprintf("node=%s policy=%s revision=%d", node.ID, policy.ID, policy.Revision), resourceStart)
	c.Step("node %s, enrollment %s and policy revision %d exist", node.ID, enrollment.Enrollment.ID, policy.Revision)

	// --- real Agent enrollment and runtime -----------------------------------
	enrollStart := time.Now()
	enrollResult, enrollStdout, enrollStderr, err := runAgentEnroll(ctx,
		filepath.Join(binaries, "fleetops-agent"), cpURL, bootstrapPath, topo.AgentDataDir())
	if err != nil {
		fail("fleetops-agent enroll failed: %v stdout=%s stderr=%s", err, enrollStdout, enrollStderr)
	}
	agentID := stringValueFromAny(enrollResult["agent_id"])
	if agentID == "" {
		fail("enroll result carried no agent_id: %s", enrollStdout)
	}
	if strings.Contains(enrollStdout+enrollStderr, enrollment.BootstrapToken) {
		fail("the bootstrap token appeared in the enroll command output")
	}
	if nodeID := stringValueFromAny(enrollResult["node_id"]); nodeID != string(node.ID) {
		fail("enroll result node_id = %q, want %q", nodeID, node.ID)
	}
	report.step("ran the real fleetops-agent enroll subcommand",
		"agent_id="+agentID+" token stayed out of argv and output", enrollStart)
	c.Step("the Agent binary enrolled as %s", agentID)

	agentStart := time.Now()
	if err := topo.StartAgent(ctx); err != nil {
		fail("start the real Agent: %v", err)
	}
	report.step("started the real fleetops-agent against the Control Plane",
		"process reached its runtime-started log line", agentStart)
	c.Step("the Agent runtime started with the enrolled identity")

	// --- durable evidence -----------------------------------------------------
	controlPlaneProbe, err := newSQLiteProbe(filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db"))
	if err != nil {
		fail("open the Control Plane database: %v", err)
	}
	defer func() { _ = controlPlaneProbe.close() }()
	agentProbe, err := newSQLiteProbe(filepath.Join(topo.AgentDataDir(), "agent-state.db"))
	if err != nil {
		fail("open the Agent database: %v", err)
	}
	defer func() { _ = agentProbe.close() }()

	heartbeatStart := time.Now()
	count, err := waitForCount(ctx, controlPlaneProbe,
		`SELECT COUNT(*) FROM agent_heartbeats WHERE agent_id = ?`, 30*time.Second, agentID)
	if err != nil {
		fail("wait for a durable heartbeat: %v (rows=%d)", err, count)
	}
	report.step("persisted a signed heartbeat", fmt.Sprintf("agent_heartbeats rows for %s: %d", agentID, count), heartbeatStart)

	configStart := time.Now()
	revisionRows, err := waitForCount(ctx, agentProbe,
		`SELECT COUNT(*) FROM agent_config_revision WHERE revision > 0`, 20*time.Second)
	if err != nil {
		fail("wait for the Agent to accept a configuration revision: %v", err)
	}
	report.step("the Agent durably accepted the server-resolved policy revision",
		fmt.Sprintf("agent_config_revision rows: %d", revisionRows), configStart)

	metricStart := time.Now()
	samples, err := waitForCount(ctx, controlPlaneProbe,
		`SELECT COUNT(*) FROM metric_samples WHERE agent_id = ?`, 150*time.Second, agentID)
	if err != nil {
		fail("wait for metric samples: %v (rows=%d)", err, samples)
	}
	inventoryCount, err := waitForCount(ctx, controlPlaneProbe,
		`SELECT COUNT(*) FROM inventory_snapshots WHERE agent_id = ?`, 30*time.Second, agentID)
	if err != nil {
		fail("wait for an inventory snapshot: %v (rows=%d)", err, inventoryCount)
	}
	eventCount, err := waitForCount(ctx, controlPlaneProbe,
		`SELECT COUNT(*) FROM events WHERE type = 'node.enrolled' AND node_id = ?`, 30*time.Second, node.ID)
	if err != nil {
		fail("wait for the node.enrolled event: %v (rows=%d)", err, eventCount)
	}
	report.step("ingested metrics, inventory and the enrollment event",
		fmt.Sprintf("metric_samples=%d inventory_snapshots=%d node.enrolled=%d", samples, inventoryCount, eventCount), metricStart)
	c.Step("persisted %d metric samples, %d inventory snapshot and %d node.enrolled event",
		samples, inventoryCount, eventCount)

	notificationStart := time.Now()
	var notificationTitle, notificationMessage string
	if err := topology.WaitFor(ctx, 30*time.Second, func() bool {
		for _, message := range topo.Gotify.Messages() {
			if strings.Contains(message.Title, "Node enrolled") {
				notificationTitle = message.Title
				notificationMessage = message.Message
				return true
			}
		}
		return false
	}); err != nil {
		fail("wait for the Gotify delivery: %v (messages=%d)", err, len(topo.Gotify.Messages()))
	}
	if !strings.Contains(notificationMessage, string(node.ID)) {
		fail("notification message %q does not identify node %s", notificationMessage, node.ID)
	}
	report.step("delivered the event notification through the mock Gotify endpoint",
		"title="+notificationTitle, notificationStart)
	c.Step("notification delivered: %s", notificationTitle)

	// --- REST readback --------------------------------------------------------
	readStart := time.Now()
	status, raw, err = browser.do(ctx, "GET", "/api/v1/nodes/"+string(node.ID), nil, "")
	if err != nil || status != 200 {
		fail("read the node back: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var activeNode generated.Node
	if !decodeAcceptance(c, raw, &activeNode, "node read") {
		return
	}
	if activeNode.Status != generated.NodeStatusActive || !activeNode.AgentRegistered {
		fail("node after enrollment = %q registered=%v, want active/true", activeNode.Status, activeNode.AgentRegistered)
	}
	if activeNode.LastHeartbeatAt == nil {
		fail("node readback has no last_heartbeat_at")
	}
	if activeNode.Platform == nil {
		fail("node readback has no inventory platform")
	}
	c.Step("node readback is active, registered, with a heartbeat and platform")

	status, raw, err = browser.do(ctx, "GET", "/api/v1/agents/"+agentID, nil, "")
	if err != nil || status != 200 {
		fail("read the Agent identity back: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var agent generated.AgentIdentity
	if !decodeAcceptance(c, raw, &agent, "agent read") {
		return
	}
	if agent.Status != generated.AgentIdentityStatusActive || agent.LastSeenAt == nil {
		fail("Agent after telemetry = %q last_seen=%v, want active with a seen time", agent.Status, agent.LastSeenAt)
	}
	c.Step("Agent identity readback is active with a last-seen instant")

	status, raw, err = browser.do(ctx, "GET", "/api/v1/nodes/"+string(node.ID)+"/collection-policy", nil, "")
	if err != nil || status != 200 {
		fail("read the effective policy: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var effective generated.EffectiveCollectionPolicy
	if !decodeAcceptance(c, raw, &effective, "effective policy") {
		return
	}
	if effective.ResolvedFrom != generated.CollectionPolicyScopeGlobal || effective.PolicyID == nil || *effective.PolicyID != policy.ID {
		fail("effective policy resolved_from=%q policy_id=%v, want global/%s", effective.ResolvedFrom, effective.PolicyID, policy.ID)
	}
	c.Step("effective policy provenance is global policy %s", policy.ID)

	status, raw, err = browser.do(ctx, "GET", "/api/v1/events?node_id="+string(node.ID)+"&limit=10", nil, "")
	if err != nil || status != 200 {
		fail("read events: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var events generated.EventList
	if !decodeAcceptance(c, raw, &events, "event list") {
		return
	}
	foundEnrolled := false
	for _, event := range events.Items {
		if event.Type == generated.EventTypeNodeEnrolled {
			foundEnrolled = true
			break
		}
	}
	if !foundEnrolled {
		fail("event list did not contain node.enrolled")
	}
	c.Step("event list read back with node.enrolled")
	report.step("read node, Agent, effective policy and events back through REST",
		"all four responses reflected the accepted state", readStart)

	report.Details["node_id"] = string(node.ID)
	report.Details["agent_id"] = agentID
	report.Details["policy_id"] = policy.ID
	report.Details["metric_samples"] = fmt.Sprintf("%d", samples)
	report.Details["inventory_snapshots"] = fmt.Sprintf("%d", inventoryCount)
	report.Details["gotify_title"] = notificationTitle
	report.Status = "passed"
	report.Failure = ""
	c.Detail("node", node.ID)
	c.Detail("agent", agentID)
	c.Detail("policy", policy.ID)
	c.Detail("metricSamples", samples)
	c.Detail("inventorySnapshots", inventoryCount)
	c.Detail("gotifyTitle", notificationTitle)
	c.Pass()
}

// waitForHTTPStatus polls a URL until it answers 200.
func waitForHTTPStatus(ctx context.Context, url string, timeout time.Duration) error {
	client := &http.Client{Timeout: 2 * time.Second}
	return topology.WaitFor(ctx, timeout, func() bool {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false
		}
		response, err := client.Do(request)
		if err != nil {
			return false
		}
		defer func() { _ = response.Body.Close() }()
		return response.StatusCode == http.StatusOK
	})
}

// stringValueFromAny reads a string from a decoded JSON object.
func stringValueFromAny(value any) string {
	text, _ := value.(string)
	return text
}

// acceptanceReportJSON is the machine-readable companion of report.md.
type acceptanceReportJSON struct {
	Status   string            `json:"status"`
	Started  time.Time         `json:"started"`
	Steps    []acceptanceStep  `json:"steps"`
	Versions map[string]any    `json:"versions"`
	Details  map[string]string `json:"details,omitempty"`
}

func writeAcceptanceJSON(path string, report *acceptanceReport) error {
	versions := make(map[string]any, len(report.Versions))
	for name, document := range report.Versions {
		versions[name] = document
	}
	document := acceptanceReportJSON{
		Status:   report.Status,
		Started:  report.Started,
		Steps:    report.Steps,
		Versions: versions,
		Details:  report.Details,
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0o644)
}
