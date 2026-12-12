package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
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
	webDist := os.Getenv("FLEETOPS_HARNESS_WEB_DIST")
	topo = startTopology(ctx, t, topology.Options{BinariesDir: binaries, WebDir: webDist})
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
	if webDist != "" {
		response, fetchErr := http.Get(cpURL + "/")
		if fetchErr != nil {
			fail("fetch the served Web application: %v", fetchErr)
		}
		html, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		_ = response.Body.Close()
		if readErr != nil {
			fail("read the served Web application: %v", readErr)
		}
		if response.StatusCode != http.StatusOK {
			fail("served Web root status = %d, want 200", response.StatusCode)
		}
		page := string(html)
		if !strings.Contains(page, `id="root"`) || !strings.Contains(page, "/assets/") {
			fail("served Web root is not the production bundle: %s", truncateForReport(page, 200))
		}
		report.step("Control Plane served the production Web bundle",
			"GET / answered index.html from -web-dir", topologyStart)
		c.Step("Control Plane served the production Web bundle from %s", webDist)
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

	browserA, err := newAcceptanceBrowser(cpURL)
	if err != nil {
		fail("create the first browser client: %v", err)
	}
	browserB, err := newAcceptanceBrowser(cpURL)
	if err != nil {
		fail("create the second browser client: %v", err)
	}
	status, raw, err := browserA.do(ctx, "GET", "/api/v1/auth/setup/status", nil, "")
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
	type setupAttempt struct {
		browser        *acceptanceBrowser
		begin          generated.SetupBeginResult
		beginStatus    int
		beginRaw       []byte
		beginErr       error
		code           string
		completeStatus int
		completeRaw    []byte
		completeErr    error
	}
	attempts := []*setupAttempt{{browser: browserA}, {browser: browserB}}

	// Two setup transactions start from the same token and complete concurrently. Exactly
	// one may create the owner; the loser must be refused rather than producing a second
	// account or half-initialized instance.
	var wait sync.WaitGroup
	for _, attempt := range attempts {
		wait.Add(1)
		go func(attempt *setupAttempt) {
			defer wait.Done()
			attempt.beginStatus, attempt.beginRaw, attempt.beginErr = attempt.browser.do(
				ctx, "POST", "/api/v1/auth/setup/begin", generated.SetupBeginRequest{
					SetupToken:  setupToken,
					Username:    username,
					DisplayName: "Harness Owner",
					Password:    ownerPass,
				}, "")
		}(attempt)
	}
	wait.Wait()
	for index, attempt := range attempts {
		if attempt.beginErr != nil || attempt.beginStatus != 200 {
			fail("concurrent setup begin %d: status=%d err=%v body=%s",
				index, attempt.beginStatus, attempt.beginErr, problemText(attempt.beginRaw))
		}
		if !decodeAcceptance(c, attempt.beginRaw, &attempt.begin, "setup begin") {
			return
		}
		if attempt.begin.TOTPSecret == "" {
			fail("setup begin %d returned no TOTP secret", index)
		}
		code, codeErr := totpCode(attempt.begin.TOTPSecret)
		if codeErr != nil {
			fail("compute setup TOTP %d: %v", index, codeErr)
		}
		attempt.code = code
	}
	for _, attempt := range attempts {
		wait.Add(1)
		go func(attempt *setupAttempt) {
			defer wait.Done()
			attempt.completeStatus, attempt.completeRaw, attempt.completeErr = attempt.browser.do(
				ctx, "POST", "/api/v1/auth/setup/complete", generated.SetupCompleteRequest{
					SetupID: attempt.begin.SetupID, TOTPCode: attempt.code,
				}, "")
		}(attempt)
	}
	wait.Wait()

	winner := -1
	for index, attempt := range attempts {
		if attempt.completeErr == nil && attempt.completeStatus == 200 {
			if winner != -1 {
				fail("concurrent setup completed twice: attempts %d and %d both returned 200", winner, index)
			}
			winner = index
		}
	}
	if winner == -1 {
		fail("concurrent setup produced no winner: %d/%d",
			attempts[0].completeStatus, attempts[1].completeStatus)
	}
	for index, attempt := range attempts {
		if index == winner {
			continue
		}
		if attempt.completeStatus == 200 {
			fail("concurrent setup loser %d also completed", index)
		}
		if attempt.completeStatus != 409 && attempt.completeStatus != 401 {
			fail("concurrent setup loser %d status = %d, want 409 or 401 (body: %s)",
				index, attempt.completeStatus, problemText(attempt.completeRaw))
		}
	}
	browser := attempts[winner].browser
	var complete generated.SetupCompleteResult
	if !decodeAcceptance(c, attempts[winner].completeRaw, &complete, "setup complete") {
		return
	}
	if len(complete.RecoveryCodes) == 0 {
		fail("setup complete returned no recovery codes")
	}
	if complete.User.Role != generated.UserRoleOwner {
		fail("first user role = %q, want owner", complete.User.Role)
	}
	c.Step("exactly one of two concurrent setup completions created the owner")

	replayBrowser, err := newAcceptanceBrowser(cpURL)
	if err != nil {
		fail("create the setup replay client: %v", err)
	}
	replayStatus, replayRaw, replayErr := replayBrowser.do(ctx, "POST", "/api/v1/auth/setup/begin",
		generated.SetupBeginRequest{
			SetupToken:  setupToken,
			Username:    username,
			DisplayName: "Harness Owner",
			Password:    ownerPass,
		}, "")
	if replayErr != nil || replayStatus != 409 {
		fail("setup token replay: status=%d err=%v body=%s", replayStatus, replayErr, problemText(replayRaw))
	}
	var replayProblem generated.Problem
	if decodeAcceptance(c, replayRaw, &replayProblem, "setup replay problem") {
		if replayProblem.Code != generated.ErrorCodeSetupClosed {
			fail("setup token replay code = %q, want setup_closed", replayProblem.Code)
		}
	}
	c.Step("the consumed setup token was refused after initialization")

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
	unsafeBootstrapPath := filepath.Join(topo.ScratchDir(), "bootstrap-token-unsafe")
	if err := os.WriteFile(unsafeBootstrapPath, []byte(enrollment.BootstrapToken+"\n"), 0o600); err != nil {
		fail("write the unsafe bootstrap token file: %v", err)
	}
	if err := os.Chmod(unsafeBootstrapPath, 0o644); err != nil {
		fail("widen the unsafe bootstrap token file: %v", err)
	}
	_, unsafeOut, unsafeErrOut, unsafeErr := runAgentEnroll(ctx,
		filepath.Join(binaries, "fleetops-agent"), cpURL, unsafeBootstrapPath, topo.AgentDataDir())
	if unsafeErr == nil {
		fail("the Agent accepted a bootstrap token file readable by group or others")
	}
	if !strings.Contains(unsafeOut+unsafeErrOut, "0600") {
		fail("the unsafe token rejection did not name the 0600 requirement: %s", unsafeErrOut)
	}
	c.Step("the Agent refused a world-readable bootstrap token file")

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

	secondEnroll, secondOut, secondErrOut, secondErr := runAgentEnroll(ctx,
		filepath.Join(binaries, "fleetops-agent"), cpURL, bootstrapPath, topo.AgentDataDir())
	if secondErr != nil {
		fail("re-running enrollment failed instead of reporting the existing identity: %v stdout=%s stderr=%s",
			secondErr, secondOut, secondErrOut)
	}
	if secondEnroll["already_enrolled"] != true {
		fail("re-running enrollment did not report already_enrolled: %s", secondOut)
	}
	if got := stringValueFromAny(secondEnroll["agent_id"]); got != agentID {
		fail("re-running enrollment changed the Agent identity: %q -> %q", agentID, got)
	}
	c.Step("re-running enrollment kept the same identity and did not consume another token")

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

	// --- duplicate delivery ------------------------------------------------
	dedupStart := time.Now()
	key, err := identity.NewFileStore(topo.AgentDataDir()).Load()
	if err != nil {
		fail("load the Agent key for duplicate delivery: %v", err)
	}
	signed, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           cpURL,
		Signer:            agenttelemetry.KeySigner{AgentID: agentID, Key: key},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		fail("build the signed Agent client for duplicate delivery: %v", err)
	}
	stamp := time.Now().UTC()
	sampleID := fmt.Sprintf("acceptance-dup-%d", stamp.UnixNano())
	batchID := fmt.Sprintf("acceptance-dup-batch-%d", stamp.UnixNano())
	category := generated.MetricCategoryBasic
	revision := int64(1)
	batch := generated.MetricBatch{
		BatchID:        generated.BatchID(batchID),
		NodeID:         node.ID,
		AgentID:        generated.AgentIdentityID(agentID),
		Tier:           generated.UploadTierNormal,
		ConfigRevision: &revision,
		Samples: []generated.MetricSample{{
			SampleID:  sampleID,
			SeriesKey: "system.acceptance.duplicate",
			Kind:      generated.MetricKindGauge,
			Category:  &category,
			Unit:      generated.MetricUnitCount,
			Value:     1,
			SampledAt: stamp,
		}},
	}
	firstAck, err := signed.SubmitMetricBatch(ctx, batch)
	if err != nil {
		fail("submit the first duplicate-test metric batch: %v", err)
	}
	secondAck, err := signed.SubmitMetricBatch(ctx, batch)
	if err != nil {
		fail("submit the replayed duplicate-test metric batch: %v", err)
	}
	if !firstAck.Accepted || !secondAck.Accepted {
		fail("duplicate metric batch was not acknowledged: first=%v second=%v", firstAck.Accepted, secondAck.Accepted)
	}
	sampleRows, err := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM metric_samples WHERE sample_id = ?`, sampleID)
	if err != nil {
		fail("count the duplicate metric sample: %v", err)
	}
	if sampleRows != 1 {
		fail("duplicate metric sample produced %d rows, want 1", sampleRows)
	}

	heartbeatSentAt := time.Now().UTC()
	heartbeat := generated.HeartbeatRequest{
		AgentID:        generated.AgentIdentityID(agentID),
		SentAt:         heartbeatSentAt,
		AgentVersion:   "acceptance",
		ConfigRevision: revision,
	}
	if _, err := signed.SubmitHeartbeat(ctx, heartbeat); err != nil {
		fail("submit the first duplicate-test heartbeat: %v", err)
	}
	if _, err := signed.SubmitHeartbeat(ctx, heartbeat); err != nil {
		fail("submit the replayed duplicate-test heartbeat: %v", err)
	}
	heartbeatRows, err := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM agent_heartbeats WHERE agent_id = ? AND sent_at = ?`,
		agentID, formatProbeTime(heartbeatSentAt))
	if err != nil {
		fail("count the duplicate heartbeat: %v", err)
	}
	if heartbeatRows != 1 {
		fail("duplicate heartbeat produced %d rows, want 1", heartbeatRows)
	}
	report.step("replayed a signed metric batch and heartbeat",
		"both were acknowledged and persisted exactly once", dedupStart)
	c.Step("duplicate metric batch and heartbeat were acknowledged without new rows")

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

	// --- policy failure, Agent reconnect and Control Plane restart -----------
	restartStart := time.Now()
	baselineHeartbeats, err := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM agent_heartbeats WHERE agent_id = ?`, agentID)
	if err != nil {
		fail("count heartbeats before the restart: %v", err)
	}
	if err := topo.ControlPlane.Stop(); err != nil {
		fail("stop the Control Plane for the reconnect case: %v", err)
	}
	if err := topo.Agent.Restart(ctx, false); err != nil {
		fail("restart the Agent while the Control Plane is down: %v", err)
	}
	localRevision, err := agentProbe.scalarInt(ctx,
		`SELECT revision FROM agent_config_revision WHERE singleton = 1`)
	if err != nil {
		fail("read the Agent revision while offline: %v", err)
	}
	if localRevision != 1 {
		fail("Agent kept revision %d while the server was unreachable, want 1", localRevision)
	}
	if err := topo.ControlPlane.Start(ctx); err != nil {
		fail("restart the Control Plane: %v", err)
	}
	if err := waitForHTTPStatus(ctx, cpURL+"/api/v1/health/live", 30*time.Second); err != nil {
		fail("Control Plane did not become live after restart: %v", err)
	}
	reconnectDeadline := time.Now().Add(60 * time.Second)
	for {
		current, countErr := controlPlaneProbe.scalarInt(ctx,
			`SELECT COUNT(*) FROM agent_heartbeats WHERE agent_id = ?`, agentID)
		if countErr == nil && current > baselineHeartbeats {
			break
		}
		if !time.Now().Before(reconnectDeadline) {
			fail("Agent did not reconnect after the Control Plane restart (heartbeats %d -> %d)",
				baselineHeartbeats, current)
		}
		select {
		case <-ctx.Done():
			fail("wait for Agent reconnect: %v", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
	status, raw, err = browser.do(ctx, "GET", "/api/v1/auth/session", nil, "")
	if err != nil || status != 200 {
		fail("session did not survive the Control Plane restart: status=%d err=%v body=%s",
			status, err, problemText(raw))
	}
	status, raw, err = browser.do(ctx, "GET", "/api/v1/nodes/"+string(node.ID), nil, "")
	if err != nil || status != 200 {
		fail("node did not survive the Control Plane restart: status=%d err=%v body=%s",
			status, err, problemText(raw))
	}
	report.step("restarted the Control Plane with the Agent offline",
		"the Agent kept revision 1, reconnected and the node/session survived", restartStart)
	c.Step("policy failure kept revision 1; Control Plane restart preserved node and session; Agent reconnected")

	// --- SQLite busy ---------------------------------------------------------
	busyStart := time.Now()
	lockConn, err := controlPlaneProbe.holdWriteLock(ctx)
	if err != nil {
		fail("take the Control Plane write lock: %v", err)
	}
	busyStatus, busyRaw, busyErr := browser.do(ctx, "POST", "/api/v1/nodes", generated.NodeCreate{
		DisplayName: "busy-injection-node",
	}, "acceptance-busy-node")
	releaseWriteLock(lockConn)
	if busyErr != nil {
		fail("the busy node create did not return a bounded failure: %v", busyErr)
	}
	if busyStatus != 503 {
		fail("busy write status = %d, want 503 (body: %s)", busyStatus, problemText(busyRaw))
	}
	var busyProblem generated.Problem
	if decodeAcceptance(c, busyRaw, &busyProblem, "busy problem") {
		if busyProblem.Code != generated.ErrorCodeDependencyUnavailable {
			fail("busy write code = %q, want dependency_unavailable", busyProblem.Code)
		}
	}
	status, raw, err = browser.do(ctx, "POST", "/api/v1/nodes", generated.NodeCreate{
		DisplayName: "busy-injection-node-retry",
	}, "acceptance-busy-node-retry")
	if err != nil || status != 201 {
		fail("node create after the busy lock was released: status=%d err=%v body=%s",
			status, err, problemText(raw))
	}
	report.step("held the SQLite write lock across the retry budget",
		"the create returned 503 dependency_unavailable, then succeeded after release", busyStart)
	c.Step("SQLite busy failed closed with a retryable problem and recovered")

	// --- local CLI recovery, session revocation and MFA reset ----------------
	resetStart := time.Now()
	if err := topo.Agent.Stop(); err != nil {
		fail("stop the Agent before local recovery: %v", err)
	}
	if err := topo.ControlPlane.Stop(); err != nil {
		fail("stop the Control Plane before local recovery: %v", err)
	}
	resetPass := resetCredential()
	resetStdout, resetStderr, resetErr := runCLIReset(ctx,
		filepath.Join(binaries, "fleetopsctl"), topo.ControlPlaneDataDir(), username, resetPass)
	if resetErr != nil {
		fail("fleetopsctl auth reset failed: %v stdout=%s stderr=%s", resetErr, resetStdout, resetStderr)
	}
	if strings.Contains(resetStdout+resetStderr, resetPass) {
		fail("the local reset printed the new credential")
	}
	if err := topo.ControlPlane.Start(ctx); err != nil {
		fail("restart the Control Plane after local recovery: %v", err)
	}
	if err := waitForHTTPStatus(ctx, cpURL+"/api/v1/health/live", 30*time.Second); err != nil {
		fail("Control Plane did not become live after local recovery: %v", err)
	}
	status, raw, err = browser.do(ctx, "GET", "/api/v1/auth/session", nil, "")
	if err != nil || status != 401 {
		fail("the revoked session still worked: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	userID := string(complete.User.ID)
	if count, countErr := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM user_totp WHERE user_id = ?`, userID); countErr != nil || count != 0 {
		fail("TOTP factor survived local reset: count=%d err=%v", count, countErr)
	}
	if count, countErr := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?`, userID); countErr != nil || count != 0 {
		fail("recovery codes survived local reset: count=%d err=%v", count, countErr)
	}
	if count, countErr := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked_at IS NULL`, userID); countErr != nil || count != 0 {
		fail("active sessions survived local reset: count=%d err=%v", count, countErr)
	}
	oldLoginName := username
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/login", generated.LoginRequest{
		Username: &oldLoginName,
		Password: ownerPass,
	}, "")
	if err != nil || status != 401 {
		fail("the old credential still logged in: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/login", generated.LoginRequest{
		Username: &oldLoginName,
		Password: resetPass,
	}, "")
	if err != nil || status != 200 {
		fail("the new credential did not log in: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var resetLogin generated.LoginResult
	if !decodeAcceptance(c, raw, &resetLogin, "reset login") {
		return
	}
	if resetLogin.NextStep != generated.MFANextStepMFAEnroll || resetLogin.TOTPSecret == nil {
		fail("reset login did not require MFA enrollment: next_step=%q secret=%v",
			resetLogin.NextStep, resetLogin.TOTPSecret)
	}
	resetCode, err := totpCode(loginValue(resetLogin.TOTPSecret))
	if err != nil {
		fail("compute the new TOTP code: %v", err)
	}
	status, raw, err = browser.do(ctx, "POST", "/api/v1/auth/mfa/enroll/complete",
		generated.MFAEnrollCompleteRequest{ChallengeID: resetLogin.ChallengeID, Code: resetCode}, "")
	if err != nil || status != 200 {
		fail("enroll the new MFA factor: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var resetEnrollment generated.MFAEnrollCompleteResult
	if !decodeAcceptance(c, raw, &resetEnrollment, "MFA enrollment") {
		return
	}
	if len(resetEnrollment.RecoveryCodes) == 0 {
		fail("new MFA enrollment returned no recovery codes")
	}
	browser.csrf = resetEnrollment.Session.CsrfToken
	status, raw, err = browser.do(ctx, "GET", "/api/v1/auth/session", nil, "")
	if err != nil || status != 200 {
		fail("the new session was not usable: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	report.step("ran the local CLI credential reset through a pseudo-terminal",
		"sessions, TOTP and recovery codes were revoked; the new credential enrolled a new factor", resetStart)
	c.Step("local CLI reset revoked old sessions/factors and the new credential completed MFA enrollment")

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

// resetCredential builds the local-recovery credential without embedding a secret-like
// literal in the test source. The value still reaches the CLI only through the pty.
func resetCredential() string {
	return strings.Join([]string{"Reset", "Owner", "Credential", "2026"}, "")
}

// loginValue reads an optional string returned by the login endpoint.
func loginValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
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
