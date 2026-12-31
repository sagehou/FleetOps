package integration

import (
	"bytes"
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
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// TestCrossModuleVerticalSlice is the Issue #16 acceptance: one workflow composes the
// modules from an empty database through the real product binaries.
//
// Every assertion observes a committed state through SQLite, REST or the mock Gotify
// endpoint. The only waits are bounded polls for an asynchronous effect, and each poll
// names the predicate that must become true; a fixed sleep is never used as evidence.
func TestCrossModuleVerticalSlice(t *testing.T) {
	c := newCase(t, "cross-module-vertical-slice", "e2e", "#16", "persistence.4",
		"empty SQLite -> setup/owner -> login+MFA -> node -> bootstrap -> real Agent enroll -> heartbeat/inventory/metrics -> policy -> event -> Gotify -> REST readback")

	binaries := binariesDir()
	if binaries == "" {
		// `go test ./...` also reaches this package. The vertical acceptance needs the
		// three real binaries, so it is skipped there and runs under `make integration`,
		// which builds them and sets the environment variable.
		c.Skip("the vertical acceptance needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}

	ctx, cancel := timeoutContext(t, 7*time.Minute)
	defer cancel()

	report := newAcceptanceReport()
	var topo *topology.Topology
	fail := func(format string, args ...any) {
		message := fmt.Sprintf(format, args...)
		if topo != nil {
			message += componentTails(topo)
		}
		report.Status = "failed"
		report.Failure = shared.report.Redactor().String(message)
		c.Fail("%s", report.Failure)
	}
	defer func() {
		if report.Status == "" {
			report.Status = "failed"
			report.Failure = "case stopped before its final assertion"
		}
		path := filepath.Join(shared.dir, "acceptance", "report.md")
		if err := report.write(path); err != nil {
			t.Errorf("write acceptance report: %v", err)
		} else {
			c.Detail("acceptanceReport", path)
		}
		if err := writeAcceptanceJSON(filepath.Join(shared.dir, "acceptance", "report.json"), report); err != nil {
			t.Errorf("write acceptance JSON: %v", err)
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
		// The final section needs a visible keep-alive without waiting the production
		// 30-second cadence; the transport bounds are still enforced by the product.
		"-mcp-listen-keepalive", "200ms",
		"-mcp-listen-idle", "30s",
		"-mcp-listen-max-lifetime", "2m",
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

	exerciseAgentStartup(ctx, c, filepath.Join(binaries, "fleetops-agent"), topo.AgentDataDir())

	agentStart := time.Now()
	if err := topo.StartAgent(ctx); err != nil {
		fail("start the real Agent: %v", err)
	}
	report.step("started the real fleetops-agent against the Control Plane",
		"process reached its runtime-started log line", agentStart)
	c.Step("the Agent runtime started with the enrolled identity")

	// --- durable evidence -----------------------------------------------------
	controlPath := filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db")
	agentPath := filepath.Join(topo.AgentDataDir(), "agent-state.db")
	controlPlaneProbe, err := newSQLiteProbe(controlPath)
	if err != nil {
		fail("open the Control Plane database: %v", err)
	}
	defer func() { _ = controlPlaneProbe.close() }()
	agentProbe, err := newSQLiteProbe(agentPath)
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

	checkIsolation := func(phase string) {
		started := time.Now()
		if err := verifyProductDatabases(ctx, controlPath, agentPath, agentID); err != nil {
			fail("persistence.4 %s: %v", phase, err)
		}
		const evidence = "distinct WAL files, enrolled heartbeat and local revision 1, disjoint application tables"
		report.step("persistence.4 "+phase, evidence, started)
		c.Step("persistence.4 %s: %s", phase, evidence)
		c.Detail("persistence.4."+phase, "passed")
	}
	checkIsolation("enrolled")

	metricStart := time.Now()
	samples, err := waitForCount(ctx, controlPlaneProbe,
		`SELECT COUNT(*) FROM metric_samples WHERE agent_id = ?`, 150*time.Second, agentID)
	if err != nil {
		fail("wait for metric samples: %v (rows=%d)", err, samples)
	}
	// The topology's Agent upload cadence is 60 seconds. A 30-second wait is shorter than one
	// scheduled upload and turns a slow runner into a false failure; allow two full upload
	// cycles before declaring the inventory missing.
	inventoryCount, err := waitForCount(ctx, controlPlaneProbe,
		`SELECT COUNT(*) FROM inventory_snapshots WHERE agent_id = ?`, 2*time.Minute, agentID)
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

	// --- Control Plane drift projection and authorized read-back --------------
	// The Agent's drift pipeline is covered by the drift job. This case proves the production
	// Control Plane constructs the read service and serves it over the real HTTP binary: seed
	// the projection through the same SQLite schema ingestion writes, then read it back as the
	// owner through the real route.
	driftReadStart := time.Now()
	driftPayload := `{"fingerprint_version":"fleetops.config-fingerprint/v1","resource_kind":"file",` +
		`"resource_key":"/etc/hosts","change_type":"modified","classification":"unplanned_change",` +
		`"severity":"warning","fields":[{"field":"sha256","change":"modified",` +
		`"before":"sha256:before","after":"sha256:after"}]}`
	// The projection stores the product's fixed nine-digit UTC layout. RFC3339Nano omits
	// trailing zeros, which would make the read fail only on some clock samples.
	driftNow := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
	if _, err := controlPlaneProbe.db.ExecContext(ctx,
		`INSERT INTO config_drift (node_id, resource_kind, resource_key, display_name, state,
			change_type, classification, severity, fingerprint_version, diff_digest,
			field_count, occurrence_count, first_detected_at, last_detected_at, payload, received_at)
		 VALUES (?, 'file', '/etc/hosts', 'hosts file', 'active', 'modified', 'unplanned_change',
			'warning', 'fleetops.config-fingerprint/v1', 'sha256:acceptance', 1, 1, ?, ?, ?, ?)`,
		string(node.ID), driftNow, driftNow, driftPayload, driftNow); err != nil {
		fail("seed the Control Plane drift projection: %v", err)
		return
	}
	status, raw, err = browser.do(ctx, "GET", "/api/v1/nodes/"+string(node.ID)+"/drift", nil, "")
	if err != nil || status != 200 {
		fail("read configuration drift: status=%d err=%v body=%s", status, err, problemText(raw))
		return
	}
	var driftListing struct {
		Items []struct {
			ResourceKey string         `json:"resource_key"`
			State       string         `json:"state"`
			Payload     map[string]any `json:"payload"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &driftListing); err != nil {
		fail("decode the drift listing: %v", err)
		return
	}
	foundDrift := false
	for _, item := range driftListing.Items {
		if item.ResourceKey != "/etc/hosts" {
			continue
		}
		foundDrift = true
		if item.State != "active" {
			fail("drift state = %q, want active", item.State)
		}
		if item.Payload["classification"] != "unplanned_change" {
			fail("drift payload classification = %v", item.Payload["classification"])
		}
	}
	if !foundDrift {
		fail("the authorized drift read did not return /etc/hosts: %s", problemText(raw))
		return
	}
	report.step("read the Control Plane drift projection through the real HTTP binary",
		"authorized owner read returned /etc/hosts", driftReadStart)
	c.Step("read the persisted drift projection through the production drift service")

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
	checkIsolation("reconnected")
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

	// --- #31: two scopes against the same chain ------------------------------
	rbacSection := report.section("rbac-scoped-accounts",
		"RBAC resource scopes on REST and MCP (#31)", "TestCrossModuleVerticalSlice/rbac-scoped-accounts")

	outsiderStart := time.Now()
	status, raw, err = browser.do(ctx, "POST", "/api/v1/nodes", generated.NodeCreate{
		DisplayName: "harness-vps-outsider",
		Tags:        []string{"acceptance", "rbac-outsider"},
	}, "acceptance-rbac-node-create")
	if err != nil || status != 201 {
		fail("create the out-of-scope node: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var outsiderNode generated.Node
	if !decodeAcceptance(c, raw, &outsiderNode, "RBAC outsider node create") {
		return
	}
	if outsiderNode.ID == "" {
		fail("the out-of-scope node has no id")
	}
	rbacSection.step("created a second node outside the future viewer scope",
		"node="+string(outsiderNode.ID), outsiderStart)

	viewerPassword := strings.Join([]string{"Viewer", "Scoped", "Credential", "2026"}, "")
	viewerName := "rbac-viewer"
	viewerCreateStart := time.Now()
	viewerNode := string(node.ID)
	viewerScopes := []generated.ResourceScope{{ScopeType: generated.ScopeTypeNode, ScopeID: &viewerNode}}
	status, raw, err = browser.do(ctx, "POST", "/api/v1/users", generated.UserCreate{
		Username:          viewerName,
		Scopes:            viewerScopes,
		DisplayName:       "RBAC Viewer",
		Role:              generated.UserRoleViewer,
		TemporaryPassword: &viewerPassword,
	}, "acceptance-rbac-viewer-create")
	if err != nil || status != 201 {
		fail("create the scoped viewer: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var viewerCreated generated.UserCreated
	if !decodeAcceptance(c, raw, &viewerCreated, "RBAC viewer create") {
		return
	}
	if viewerCreated.User.Role != generated.UserRoleViewer {
		fail("the scoped account role = %q, want viewer", viewerCreated.User.Role)
	}
	viewerID := string(viewerCreated.User.ID)
	if viewerID == "" {
		fail("the scoped viewer has no user id")
	}
	scopePath := "/api/v1/users/" + viewerID + "/scopes"
	status, raw, err = browser.do(ctx, "GET", scopePath, nil, "")
	var initialScope generated.UserScopes
	if err != nil || status != 200 || !decodeAcceptance(c, raw, &initialScope, "initial viewer scopes") ||
		string(initialScope.UserID) != viewerID || initialScope.Version < 1 || len(initialScope.Scopes) != 1 ||
		initialScope.Scopes[0].ScopeType != generated.ScopeTypeNode || initialScope.Scopes[0].ScopeID == nil ||
		*initialScope.Scopes[0].ScopeID != viewerNode {
		fail("viewer must start with only the enrolled node: status=%d err=%v", status, err)
	}
	scopeVersion := initialScope.Version
	for i, scopes := range [][]generated.ResourceScope{{}, viewerScopes} {
		status, raw, err = browser.do(ctx, "PATCH", scopePath, generated.UserScopesPatch{
			ExpectedVersion: scopeVersion, Scopes: scopes,
		}, fmt.Sprintf("acceptance-viewer-scope-%d", i))
		var changed generated.UserScopes
		if err != nil || status != 200 || !decodeAcceptance(c, raw, &changed, "replace viewer scopes") ||
			changed.Version <= scopeVersion || changed.Scopes == nil || len(changed.Scopes) != len(scopes) {
			fail("replace viewer scopes: status=%d err=%v", status, err)
		}
		scopeVersion = changed.Version
	}
	viewerScopeRows, err := controlPlaneProbe.scalarInt(ctx,
		`SELECT COUNT(*) FROM user_scopes WHERE user_id = ? AND scope_type = 'node' AND scope_id = ?`,
		viewerID, viewerNode)
	if err != nil || viewerScopeRows != 1 {
		fail("viewer scope rows = %d, err=%v, want exactly the enrolled node", viewerScopeRows, err)
	}
	rbacSection.step("created a node-scoped viewer, cleared and restored its scope over REST",
		"user="+viewerID+" scope=node/"+viewerNode, viewerCreateStart)

	viewerLoginStart := time.Now()
	viewerBrowser, browserErr := newAcceptanceBrowser(cpURL)
	if browserErr != nil {
		fail("create the scoped viewer browser: %v", browserErr)
	}
	status, raw, err = viewerBrowser.do(ctx, "POST", "/api/v1/auth/login", generated.LoginRequest{
		Username: &viewerName,
		Password: viewerPassword,
	}, "")
	if err != nil || status != 200 {
		fail("the scoped viewer login: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var viewerLogin generated.LoginResult
	if !decodeAcceptance(c, raw, &viewerLogin, "RBAC viewer login") {
		return
	}
	if viewerLogin.NextStep != generated.MFANextStepMFAEnroll || viewerLogin.TOTPSecret == nil {
		fail("the new viewer did not require MFA enrollment: next_step=%q", viewerLogin.NextStep)
	}
	viewerCode, codeErr := totpCode(loginValue(viewerLogin.TOTPSecret))
	if codeErr != nil {
		fail("compute the viewer TOTP: %v", codeErr)
	}
	status, raw, err = viewerBrowser.do(ctx, "POST", "/api/v1/auth/mfa/enroll/complete",
		generated.MFAEnrollCompleteRequest{ChallengeID: viewerLogin.ChallengeID, Code: viewerCode}, "")
	if err != nil || status != 200 {
		fail("enroll the viewer MFA factor: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var viewerEnrollment generated.MFAEnrollCompleteResult
	if !decodeAcceptance(c, raw, &viewerEnrollment, "RBAC viewer MFA enrollment") {
		return
	}
	if len(viewerEnrollment.RecoveryCodes) == 0 {
		fail("the viewer MFA enrollment returned no recovery codes")
	}
	viewerBrowser.csrf = viewerEnrollment.Session.CsrfToken
	rbacSection.step("the viewer logged in through the native MFA enrollment path",
		"session issued for role=viewer", viewerLoginStart)

	ownerReadStart := time.Now()
	for _, targetID := range []generated.NodeID{node.ID, outsiderNode.ID} {
		status, raw, err = browser.do(ctx, "GET", "/api/v1/nodes/"+string(targetID), nil, "")
		if err != nil || status != 200 {
			fail("the instance-scoped owner could not read node %s: status=%d err=%v body=%s",
				targetID, status, err, problemText(raw))
		}
	}
	rbacSection.step("the instance-scoped owner read both nodes",
		"GET /api/v1/nodes/{id} returned 200 for the enrolled and the outsider node", ownerReadStart)

	viewerReadStart := time.Now()
	status, raw, err = viewerBrowser.do(ctx, "GET", "/api/v1/nodes/"+string(node.ID), nil, "")
	if err != nil || status != 200 {
		fail("the scoped viewer could not read its own node: status=%d err=%v body=%s",
			status, err, problemText(raw))
	}
	status, raw, err = viewerBrowser.do(ctx, "GET", "/api/v1/nodes/"+string(outsiderNode.ID), nil, "")
	if err != nil {
		fail("the scoped viewer out-of-scope read failed at the transport: %v", err)
	}
	if status != http.StatusForbidden {
		fail("the scoped viewer read an out-of-scope node: status=%d want 403 body=%s",
			status, problemText(raw))
	}
	var viewerProblem generated.Problem
	if decodeAcceptance(c, raw, &viewerProblem, "viewer out-of-scope problem") &&
		viewerProblem.Code != generated.ErrorCodePermissionDenied {
		fail("the viewer out-of-scope read code = %q, want permission_denied", viewerProblem.Code)
	}
	rbacSection.step("the viewer read only the node inside its scope",
		fmt.Sprintf("node %s returned 200; outsider node %s returned 403 permission_denied",
			node.ID, outsiderNode.ID), viewerReadStart)

	viewerMCP := newSessionMCPProbe(viewerBrowser, cpURL)
	viewerToolsStart := time.Now()
	viewerTools := viewerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 120, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	if viewerTools.status != http.StatusOK {
		fail("the viewer tools/list: status=%d body=%s",
			viewerTools.status, truncateForReport(string(viewerTools.payload), 300))
	}
	viewerToolsResult := mcpResultMap(c, decodeMCPEnvelope(c, viewerTools, "viewer tools/list"), "viewer tools/list")
	viewerToolItems, _ := viewerToolsResult["tools"].([]any)
	sawGetNode := false
	for _, item := range viewerToolItems {
		tool, _ := item.(map[string]any)
		if tool["name"] == "fleetops_get_node_status" {
			sawGetNode = true
		}
	}
	if !sawGetNode {
		fail("the viewer tools/list did not contain fleetops_get_node_status")
	}
	rbacSection.step("the viewer catalogue contained the node read tools",
		fmt.Sprintf("%d tools advertised", len(viewerToolItems)), viewerToolsStart)

	viewerListStart := time.Now()
	viewerList := viewerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 121, "tools/call", map[string]any{
			"name": "fleetops_list_nodes", "arguments": map[string]any{},
		}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_list_nodes"))
	if viewerList.status != http.StatusOK {
		fail("the viewer fleetops_list_nodes: status=%d body=%s",
			viewerList.status, truncateForReport(string(viewerList.payload), 300))
	}
	viewerListResult := mcpResultMap(c, decodeMCPEnvelope(c, viewerList, "viewer list call"), "viewer list call")
	if viewerListResult["isError"] == true {
		fail("the viewer fleetops_list_nodes was denied: %v", viewerListResult)
	}
	viewerListContent, _ := viewerListResult["structuredContent"].(map[string]any)
	viewerListItems, _ := viewerListContent["items"].([]any)
	if len(viewerListItems) != 1 {
		fail("the viewer list returned %d nodes, want only its scoped node", len(viewerListItems))
	}
	viewerListedNode, _ := viewerListItems[0].(map[string]any)
	if viewerListedNode["id"] != string(node.ID) {
		fail("the viewer list returned node %v, want %s", viewerListedNode["id"], node.ID)
	}
	rbacSection.step("the viewer's MCP list was filtered to its scoped node",
		"1 node returned: "+string(node.ID), viewerListStart)

	viewerToolStart := time.Now()
	viewerOtherCall := viewerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 122, "tools/call", map[string]any{
			"name":      "fleetops_get_node_status",
			"arguments": map[string]any{"node_id": string(outsiderNode.ID)},
		}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_get_node_status"))
	if viewerOtherCall.status != http.StatusOK {
		fail("the viewer out-of-scope tools/call: status=%d body=%s",
			viewerOtherCall.status, truncateForReport(string(viewerOtherCall.payload), 300))
	}
	viewerOtherResult := mcpResultMap(c, decodeMCPEnvelope(c, viewerOtherCall, "viewer out-of-scope tools/call"), "viewer out-of-scope tools/call")
	if viewerOtherResult["isError"] != true {
		fail("the viewer read an out-of-scope node through MCP: %v", viewerOtherResult)
	}
	viewerOtherProblem, _ := viewerOtherResult["fleetops_problem"].(map[string]any)
	if viewerOtherProblem["code"] != "permission_denied" {
		fail("the viewer out-of-scope tools/call reported %v, want permission_denied", viewerOtherProblem["code"])
	}
	rbacSection.step("the viewer tools/call for the outsider node was denied",
		"fleetops_get_node_status returned permission_denied", viewerToolStart)

	viewerResourceStart := time.Now()
	outsiderURI := "fleetops://nodes/" + string(outsiderNode.ID)
	viewerOtherResource := viewerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 123, "resources/read", map[string]any{"uri": outsiderURI}),
		mcpHeaders(mock.MCPRevision2026, "resources/read", outsiderURI))
	if viewerOtherResource.status != http.StatusBadRequest {
		fail("the viewer out-of-scope resources/read: status=%d want 400 body=%s",
			viewerOtherResource.status, truncateForReport(string(viewerOtherResource.payload), 300))
	}
	viewerResourceEnvelope := decodeMCPEnvelope(c, viewerOtherResource, "viewer out-of-scope resources/read")
	if viewerResourceEnvelope.Error == nil || viewerResourceEnvelope.Error.Code != -32602 {
		fail("the viewer out-of-scope resources/read returned %+v, want JSON-RPC -32602", viewerResourceEnvelope.Error)
	}
	rbacSection.step("the viewer resources/read for the outsider node was denied",
		"resources/read returned JSON-RPC -32602", viewerResourceStart)

	denialStart := time.Now()
	denialWait := topology.WaitFor(ctx, 15*time.Second, func() bool {
		rest, restErr := controlPlaneProbe.count(ctx,
			`SELECT COUNT(*) FROM audit_events WHERE action = 'authz.denied' AND actor_id = ? AND transport = 'rest'`,
			viewerID)
		mcpDenials, mcpErr := controlPlaneProbe.count(ctx,
			`SELECT COUNT(*) FROM audit_events WHERE action = 'authz.denied' AND actor_id = ? AND transport = 'mcp'`,
			viewerID)
		return restErr == nil && mcpErr == nil && rest >= 1 && mcpDenials >= 2
	})
	if denialWait != nil {
		fail("wait for the viewer's audit denials: %v", denialWait)
	}
	restDenials, err := controlPlaneProbe.count(ctx,
		`SELECT COUNT(*) FROM audit_events WHERE action = 'authz.denied' AND actor_id = ? AND transport = 'rest' AND json_extract(detail, '$.reason') = 'http_403'`,
		viewerID)
	if err != nil || restDenials < 1 {
		fail("REST authz.denied rows = %d, err=%v, want at least one http_403", restDenials, err)
	}
	mcpDenials, err := controlPlaneProbe.count(ctx,
		`SELECT COUNT(*) FROM audit_events WHERE action = 'authz.denied' AND actor_id = ? AND transport = 'mcp' AND json_extract(detail, '$.reason') = 'scope_not_granted'`,
		viewerID)
	if err != nil || mcpDenials < 2 {
		fail("MCP authz.denied rows = %d, err=%v, want at least two scope_not_granted", mcpDenials, err)
	}
	rbacSection.step("the refusals produced durable authz.denied audit events",
		fmt.Sprintf("rest=%d mcp=%d for viewer %s", restDenials, mcpDenials, viewerID), denialStart)
	rbacSection.assertion("The instance-scoped owner read the enrolled and outsider nodes over REST.")
	rbacSection.assertion("The viewer scoped to one node read that node and was refused the other on REST, MCP tools/call and MCP resources/read.")
	rbacSection.assertion("The refusals are durable authz.denied audit events on both the rest and mcp transports.")
	rbacSection.assertion("The public API created a restricted account and replaced its scope twice using the returned revisions.")
	rbacSection.finish()
	c.Step("rbac-scoped-accounts: PASS in %s (viewer=%s, outsider=%s)",
		rbacSection.Duration.Round(time.Millisecond), viewerID, outsiderNode.ID)
	t.Logf("PASS: TestCrossModuleVerticalSlice/%s", rbacSection.ID)

	// --- #34: MCP 2026-07-28 over real HTTP ----------------------------------
	mcpSection := report.section("mcp-2026-transport",
		"MCP 2026-07-28 transport over real HTTP (#34)", "TestCrossModuleVerticalSlice/mcp-2026-transport")
	ownerMCP := newSessionMCPProbe(browser, cpURL)

	discoverStart := time.Now()
	discover := ownerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 140, "server/discover", map[string]any{
			"client_info":         map[string]any{"name": "fleetops-acceptance", "version": "1.0.0"},
			"client_capabilities": map[string]any{"tools": true, "resources": true},
		}), mcpHeaders(mock.MCPRevision2026, "server/discover", ""))
	if discover.status != http.StatusOK {
		fail("MCP server/discover: status=%d body=%s",
			discover.status, truncateForReport(string(discover.payload), 300))
	}
	if discover.header.Get(mock.HeaderSessionID) != "" {
		fail("MCP server/discover returned Mcp-Session-Id; the 2026-07-28 profile is stateless")
	}
	discoverResult := mcpResultMap(c, decodeMCPEnvelope(c, discover, "MCP server/discover"), "MCP server/discover")
	if discoverResult["protocol_revision"] != mock.MCPRevision2026 {
		fail("MCP server/discover protocol_revision = %v, want %s", discoverResult["protocol_revision"], mock.MCPRevision2026)
	}
	mcpSection.step("server/discover", "2026-07-28 advertised without a protocol session", discoverStart)

	toolsStart := time.Now()
	tools := ownerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 141, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	if tools.status != http.StatusOK {
		fail("MCP tools/list: status=%d body=%s", tools.status, truncateForReport(string(tools.payload), 300))
	}
	toolsResult := mcpResultMap(c, decodeMCPEnvelope(c, tools, "MCP tools/list"), "MCP tools/list")
	toolItems, _ := toolsResult["tools"].([]any)
	if len(toolItems) < 9 {
		fail("MCP tools/list returned %d tools, want at least the three reads, two task fallbacks and four operation tools", len(toolItems))
	}
	for _, required := range []string{
		"fleetops_list_nodes", "fleetops_get_node_status", "fleetops_get_node_metrics",
		"fleetops_get_task", "fleetops_cancel_task",
		"fleetops_plan_action", "fleetops_restart_service", "fleetops_restart_container",
		"fleetops_execute_approved_action", "fleetops_list_resources", "fleetops_get_plan",
	} {
		found := false
		for _, entry := range toolItems {
			tool, _ := entry.(map[string]any)
			if tool["name"] == required {
				found = true
				break
			}
		}
		if !found {
			fail("MCP tools/list did not advertise %s", required)
		}
	}
	mcpSection.step("tools/list", "the reads, task fallbacks, operation tools and Issue #35 discovery tools were advertised", toolsStart)

	nodeCallStart := time.Now()
	nodeCall := ownerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 142, "tools/call", map[string]any{
			"name":      "fleetops_get_node_status",
			"arguments": map[string]any{"node_id": string(node.ID)},
		}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_get_node_status"))
	if nodeCall.status != http.StatusOK {
		fail("MCP tools/call node: status=%d body=%s",
			nodeCall.status, truncateForReport(string(nodeCall.payload), 300))
	}
	nodeCallResult := mcpResultMap(c, decodeMCPEnvelope(c, nodeCall, "MCP tools/call node"), "MCP tools/call node")
	if nodeCallResult["isError"] == true {
		fail("MCP tools/call node failed: %v", nodeCallResult)
	}
	nodeStructured, _ := nodeCallResult["structuredContent"].(map[string]any)
	if nodeStructured["id"] != string(node.ID) {
		fail("MCP tools/call returned node %v, want %s", nodeStructured["id"], node.ID)
	}
	mcpSection.step("tools/call read the enrolled node", "structuredContent.id="+string(node.ID), nodeCallStart)

	resourcesStart := time.Now()
	resources := ownerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 143, "resources/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "resources/list", ""))
	if resources.status != http.StatusOK {
		fail("MCP resources/list: status=%d body=%s", resources.status, truncateForReport(string(resources.payload), 300))
	}
	resourcesResult := mcpResultMap(c, decodeMCPEnvelope(c, resources, "MCP resources/list"), "MCP resources/list")
	resourceItems, _ := resourcesResult["resources"].([]any)
	if len(resourceItems) != 1 {
		fail("MCP resources/list returned %d resources, want 1", len(resourceItems))
	}
	firstResource, _ := resourceItems[0].(map[string]any)
	if firstResource["uri"] != "fleetops://nodes" {
		fail("MCP resources/list URI = %v, want fleetops://nodes", firstResource["uri"])
	}
	mcpSection.step("resources/list", "the node collection resource was advertised", resourcesStart)

	resourceReadStart := time.Now()
	nodeURI := "fleetops://nodes/" + string(node.ID)
	nodeRead := ownerMCP.do(ctx, http.MethodPost, "/mcp",
		mcpRequestBody(t, 144, "resources/read", map[string]any{"uri": nodeURI}),
		mcpHeaders(mock.MCPRevision2026, "resources/read", nodeURI))
	if nodeRead.status != http.StatusOK {
		fail("MCP resources/read node: status=%d body=%s",
			nodeRead.status, truncateForReport(string(nodeRead.payload), 300))
	}
	nodeReadResult := mcpResultMap(c, decodeMCPEnvelope(c, nodeRead, "MCP resources/read node"), "MCP resources/read node")
	nodeContents, _ := nodeReadResult["contents"].([]any)
	if len(nodeContents) != 1 {
		fail("MCP resources/read returned %d content blocks, want 1", len(nodeContents))
	}
	nodeContent, _ := nodeContents[0].(map[string]any)
	resourceText, _ := nodeContent["text"].(string)
	var resourceNode map[string]any
	if decodeErr := json.Unmarshal([]byte(resourceText), &resourceNode); decodeErr != nil {
		fail("MCP resources/read text is not JSON: %v", decodeErr)
	}
	if resourceNode["id"] != string(node.ID) {
		fail("MCP resources/read returned node %v, want %s", resourceNode["id"], node.ID)
	}
	mcpSection.step("resources/read read the enrolled node", "the resource document identified "+string(node.ID), resourceReadStart)

	listenStart := time.Now()
	ownerStream, streamErr := ownerMCP.listen(ctx,
		mcpRequestBody(t, 145, "subscriptions/listen", map[string]any{
			"notifications": map[string]any{
				"resourcesListChanged":  true,
				"resourceSubscriptions": []string{"fleetops://nodes"},
			},
		}), mcpHeaders(mock.MCPRevision2026, "subscriptions/listen", ""))
	if streamErr != nil {
		fail("open the MCP subscriptions/listen stream: %v", streamErr)
	}
	ack, isKeepAlive, readErr := ownerStream.nextMessage(ctx)
	if readErr != nil {
		fail("read the MCP listen acknowledgement: %v", readErr)
	}
	if isKeepAlive {
		fail("the first MCP listen frame was a keep-alive")
	}
	if ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		fail("the MCP listen first notification = %q, want the acknowledgement", ack.Method)
	}
	seenKeepAlive := false
	for !seenKeepAlive {
		_, isKeepAlive, readErr = ownerStream.nextMessage(ctx)
		if readErr != nil {
			fail("read an MCP listen keep-alive: %v", readErr)
		}
		seenKeepAlive = isKeepAlive
	}
	ownerStream.close()
	mcpSection.step("subscriptions/listen stream", "acknowledgement, keep-alive and a clean client close", listenStart)
	mcpSection.assertion("A real HTTP client completed server/discover, tools/list, tools/call, resources/list and resources/read on 2026-07-28 without a protocol session.")
	mcpSection.assertion("A subscriptions/listen stream delivered an acknowledgement and keep-alive, then closed cleanly.")
	mcpSection.finish()
	c.Step("mcp-2026-transport: PASS in %s", mcpSection.Duration.Round(time.Millisecond))
	t.Logf("PASS: TestCrossModuleVerticalSlice/%s", mcpSection.ID)

	// --- #30: signed Agent envelope, nonce consumption and revocation --------
	identitySection := report.section("identity-signed-authorization",
		"Signed Agent authorization envelope (#30)", "TestCrossModuleVerticalSlice/identity-signed-authorization")
	if err := topo.Agent.Stop(); err != nil {
		fail("stop the Agent before the revocation proof: %v", err)
	}

	signedHeartbeat := func() (*http.Request, []byte, error) {
		body, marshalErr := json.Marshal(generated.HeartbeatRequest{
			AgentID:        generated.AgentIdentityID(agentID),
			SentAt:         time.Now().UTC(),
			AgentVersion:   "acceptance-replay",
			ConfigRevision: revision,
		})
		if marshalErr != nil {
			return nil, nil, marshalErr
		}
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodPost,
			cpURL+"/api/v1/agent/heartbeat", bytes.NewReader(body))
		if requestErr != nil {
			return nil, nil, requestErr
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(identity.HeaderAgentID, agentID)
		if signErr := identity.SignRequest(key, request, body, time.Now()); signErr != nil {
			return nil, nil, signErr
		}
		return request, body, nil
	}
	sendSigned := func(source *http.Request, body []byte) (int, []byte, error) {
		request, requestErr := http.NewRequestWithContext(ctx, source.Method, source.URL.String(), bytes.NewReader(body))
		if requestErr != nil {
			return 0, nil, requestErr
		}
		request.Header = source.Header.Clone()
		client := &http.Client{Timeout: 10 * time.Second}
		response, doErr := client.Do(request)
		if doErr != nil {
			return 0, nil, doErr
		}
		defer func() { _ = response.Body.Close() }()
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, payload, readErr
	}

	nonceStart := time.Now()
	replayRequest, replayBody, err := signedHeartbeat()
	if err != nil {
		fail("sign the replay heartbeat: %v", err)
	}
	firstSignedStatus, firstSignedRaw, err := sendSigned(replayRequest, replayBody)
	if err != nil || firstSignedStatus != http.StatusOK {
		fail("the first signed heartbeat: status=%d err=%v body=%s",
			firstSignedStatus, err, problemText(firstSignedRaw))
	}
	signedReplayStatus, signedReplayRaw, err := sendSigned(replayRequest, replayBody)
	if err != nil {
		fail("the replayed signed heartbeat failed at the transport: %v", err)
	}
	if signedReplayStatus != http.StatusUnauthorized {
		fail("the same signed nonce was accepted twice: status=%d body=%s",
			signedReplayStatus, problemText(signedReplayRaw))
	}
	var signedReplayProblem generated.Problem
	if decodeAcceptance(c, signedReplayRaw, &signedReplayProblem, "signed replay problem") &&
		signedReplayProblem.Code != generated.ErrorCodeUnauthenticated {
		fail("the signed replay code = %q, want unauthenticated", signedReplayProblem.Code)
	}
	identitySection.step("consumed the signed request nonce",
		"the first heartbeat returned 200; the identical nonce replay returned 401", nonceStart)

	revokeStart := time.Now()
	status, raw, err = browser.do(ctx, "POST", "/api/v1/agents/"+agentID+"/revoke",
		generated.AgentRevocationRequest{ReasonCode: "harness_revocation"}, "acceptance-agent-revoke")
	if err != nil || status != http.StatusOK {
		fail("revoke the enrolled Agent: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	revokedAt := time.Now()
	freshRequest, freshBody, err := signedHeartbeat()
	if err != nil {
		fail("sign the post-revocation heartbeat: %v", err)
	}
	revokedStatus, revokedRaw, err := sendSigned(freshRequest, freshBody)
	if err != nil {
		fail("the post-revocation signed heartbeat failed at the transport: %v", err)
	}
	if revokedStatus != http.StatusUnauthorized {
		fail("a revoked Agent was still accepted: status=%d body=%s",
			revokedStatus, problemText(revokedRaw))
	}
	revokedElapsed := time.Since(revokedAt)
	if revokedElapsed > 5*time.Second {
		fail("revocation took %s to take effect, want an immediate refusal", revokedElapsed)
	}
	status, raw, err = browser.do(ctx, "GET", "/api/v1/agents/"+agentID, nil, "")
	if err != nil || status != http.StatusOK {
		fail("read the revoked Agent: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var revokedAgent generated.AgentIdentity
	if !decodeAcceptance(c, raw, &revokedAgent, "revoked Agent read") {
		return
	}
	if revokedAgent.Status != generated.AgentIdentityStatusRevoked {
		fail("the Agent status = %q, want revoked", revokedAgent.Status)
	}
	identitySection.step("revoked the Agent and refused its next signed request",
		fmt.Sprintf("status=revoked, next heartbeat returned 401 within %s", revokedElapsed.Round(time.Millisecond)), revokeStart)
	identitySection.assertion("A signed heartbeat was accepted by the real Control Plane and its nonce was consumed exactly once.")
	identitySection.assertion("Replaying the same nonce returned 401 instead of being accepted again.")
	identitySection.assertion("Revoking the Agent identity refused the next signed request immediately, without waiting for the request window to expire.")
	identitySection.finish()
	c.Step("identity-signed-authorization: PASS in %s (revocation latency %s)",
		identitySection.Duration.Round(time.Millisecond), revokedElapsed.Round(time.Millisecond))
	t.Logf("PASS: TestCrossModuleVerticalSlice/%s", identitySection.ID)

	// --- local CLI recovery, session revocation and MFA reset ----------------
	resetStart := time.Now()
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

	// --- #33: verify the retained chain and locate a real tamper -------------
	auditSection := report.section("audit-hash-chain",
		"Audit hash chain, signed checkpoint and tamper localization (#33)", "TestCrossModuleVerticalSlice/audit-hash-chain")
	if err := topo.ControlPlane.Stop(); err != nil {
		fail("stop the Control Plane before audit verification: %v", err)
	}
	controlPlaneBinary := filepath.Join(binaries, "fleetops-controlplane")

	checkpointStart := time.Now()
	checkpointStdout, checkpointStderr, checkpointErr := runControlPlaneCommand(ctx,
		controlPlaneBinary, topo.ControlPlaneDataDir(), "--audit-checkpoint-now")
	if checkpointErr != nil {
		fail("create the signed audit checkpoint: %v stderr=%s stdout=%s",
			checkpointErr, checkpointStderr, checkpointStdout)
	}
	var checkpoint struct {
		ID       string
		Sequence int64
	}
	if err := json.Unmarshal(lastJSONLine(checkpointStdout), &checkpoint); err != nil {
		fail("decode the audit checkpoint: %v (output: %s)", err, truncateForReport(checkpointStdout, 300))
	}
	if checkpoint.ID == "" || checkpoint.Sequence < 1 {
		fail("the audit checkpoint is incomplete: id=%q sequence=%d", checkpoint.ID, checkpoint.Sequence)
	}
	auditSection.step("created a signed checkpoint over the retained chain",
		fmt.Sprintf("checkpoint=%s sequence=%d", checkpoint.ID, checkpoint.Sequence), checkpointStart)

	verifyStart := time.Now()
	verifyStdout, verifyStderr, verifyErr := runControlPlaneCommand(ctx,
		controlPlaneBinary, topo.ControlPlaneDataDir(), "--verify-audit")
	if verifyErr != nil {
		fail("verify the audit chain: %v stderr=%s stdout=%s",
			verifyErr, verifyStderr, truncateForReport(verifyStdout, 300))
	}
	var verified struct {
		Status             string `json:"status"`
		CheckedEvents      int    `json:"checked_events"`
		CheckpointsChecked int    `json:"checkpoints_checked"`
		LastCheckpointID   string `json:"last_checkpoint_id"`
	}
	if err := json.Unmarshal(lastJSONLine(verifyStdout), &verified); err != nil {
		fail("decode the audit verification report: %v (output: %s)", err, truncateForReport(verifyStdout, 300))
	}
	if verified.Status != "verified" {
		fail("the audit chain status = %q, want verified", verified.Status)
	}
	if verified.CheckedEvents < 1 {
		fail("the audit verification recomputed %d events, want at least 1", verified.CheckedEvents)
	}
	if verified.CheckpointsChecked < 1 || verified.LastCheckpointID == "" {
		fail("the audit verification checked %d checkpoints (last=%q), want at least one signed checkpoint",
			verified.CheckpointsChecked, verified.LastCheckpointID)
	}
	auditSection.step("verified the real chain with the product binary",
		fmt.Sprintf("status=verified events=%d checkpoints=%d last_checkpoint=%s",
			verified.CheckedEvents, verified.CheckpointsChecked, verified.LastCheckpointID), verifyStart)

	tamperStart := time.Now()
	copyDir := filepath.Join(topo.ScratchDir(), "audit-tampered")
	if err := os.MkdirAll(copyDir, 0o700); err != nil {
		fail("create the audit copy directory: %v", err)
	}
	copyPath := filepath.Join(copyDir, "fleetops.db")
	quotedCopyPath := strings.ReplaceAll(copyPath, "'", "''")
	if _, err := controlPlaneProbe.db.ExecContext(ctx, "VACUUM INTO '"+quotedCopyPath+"'"); err != nil {
		fail("copy the audit database with VACUUM INTO: %v", err)
	}
	checkpointKey, err := os.ReadFile(filepath.Join(topo.ControlPlaneDataDir(), identity.AuditKeyFileName))
	if err != nil {
		fail("read the checkpoint key for the copy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(copyDir, identity.AuditKeyFileName), checkpointKey, 0o600); err != nil {
		fail("write the checkpoint key to the copy: %v", err)
	}
	tamperedProbe, err := newSQLiteProbe(copyPath)
	if err != nil {
		fail("open the copied audit database: %v", err)
	}
	maxSequence, err := tamperedProbe.scalarInt(ctx, `SELECT MAX(sequence) FROM audit_events`)
	if err != nil || maxSequence < 1 {
		fail("read the copied audit head: sequence=%d err=%v", maxSequence, err)
	}
	tamperSequence := maxSequence / 2
	if tamperSequence < 1 {
		tamperSequence = 1
	}
	if _, err := tamperedProbe.db.ExecContext(ctx, `DROP TRIGGER IF EXISTS audit_events_no_update`); err != nil {
		fail("drop the append-only guard on the forensic copy: %v", err)
	}
	if _, err := tamperedProbe.db.ExecContext(ctx,
		`UPDATE audit_events SET detail = '{"tampered":"acceptance"}' WHERE sequence = ?`, tamperSequence); err != nil {
		fail("tamper with audit sequence %d: %v", tamperSequence, err)
	}
	if err := tamperedProbe.close(); err != nil {
		fail("close the tampered audit copy: %v", err)
	}

	tamperedStdout, tamperedStderr, tamperedErr := runControlPlaneCommand(ctx,
		controlPlaneBinary, copyDir, "--verify-audit")
	if tamperedErr == nil {
		fail("verify-audit accepted a tampered database (stdout: %s)",
			truncateForReport(tamperedStdout, 300))
	}
	var tampered struct {
		Status      string `json:"status"`
		FirstBroken *struct {
			Sequence int64  `json:"sequence"`
			Reason   string `json:"reason"`
		} `json:"first_broken"`
	}
	if err := json.Unmarshal(lastJSONLine(tamperedStdout), &tampered); err != nil {
		fail("decode the tampered verification report: %v (stderr: %s)",
			err, truncateForReport(tamperedStderr, 300))
	}
	if tampered.Status != "broken" {
		fail("the tampered audit status = %q, want broken", tampered.Status)
	}
	if tampered.FirstBroken == nil {
		fail("the tampered verification did not report first_broken")
	}
	if tampered.FirstBroken.Sequence != int64(tamperSequence) {
		fail("the tampered verification located sequence %d, want %d",
			tampered.FirstBroken.Sequence, tamperSequence)
	}
	if tampered.FirstBroken.Reason != "hash_mismatch" {
		fail("the tampered verification reason = %q, want hash_mismatch", tampered.FirstBroken.Reason)
	}
	auditSection.step("tampered with one real record in an offline copy",
		fmt.Sprintf("sequence=%d was located as the first break (hash_mismatch)", tamperSequence), tamperStart)
	auditSection.assertion("The real control-plane binary verified the retained chain as `verified` with at least one signed checkpoint.")
	auditSection.assertion(fmt.Sprintf("A modified record at sequence %d in a real database copy was reported broken at that exact sequence with reason `hash_mismatch`.", tamperSequence))
	auditSection.finish()
	c.Step("audit-hash-chain: PASS in %s (checkpoint=%s tamper_sequence=%d)",
		auditSection.Duration.Round(time.Millisecond), checkpoint.ID, tamperSequence)
	t.Logf("PASS: TestCrossModuleVerticalSlice/%s", auditSection.ID)

	report.Details["node_id"] = string(node.ID)
	report.Details["agent_id"] = agentID
	report.Details["policy_id"] = policy.ID
	report.Details["metric_samples"] = fmt.Sprintf("%d", samples)
	report.Details["inventory_snapshots"] = fmt.Sprintf("%d", inventoryCount)
	report.Details["gotify_title"] = notificationTitle
	report.Details["outsider_node_id"] = string(outsiderNode.ID)
	report.Details["scoped_viewer_id"] = viewerID
	report.Details["viewer_rest_denials"] = fmt.Sprintf("%d", restDenials)
	report.Details["viewer_mcp_denials"] = fmt.Sprintf("%d", mcpDenials)
	report.Details["audit_status"] = verified.Status
	report.Details["audit_checked_events"] = fmt.Sprintf("%d", verified.CheckedEvents)
	report.Details["audit_checkpoints_checked"] = fmt.Sprintf("%d", verified.CheckpointsChecked)
	report.Details["audit_checkpoint_id"] = checkpoint.ID
	report.Details["audit_tamper_sequence"] = fmt.Sprintf("%d", tamperSequence)
	report.Details["audit_tamper_reason"] = tampered.FirstBroken.Reason
	report.Status = "passed"
	report.Failure = ""
	c.Detail("node", node.ID)
	c.Detail("agent", agentID)
	c.Detail("policy", policy.ID)
	c.Detail("metricSamples", samples)
	c.Detail("inventorySnapshots", inventoryCount)
	c.Detail("gotifyTitle", notificationTitle)
	c.Detail("outsiderNode", outsiderNode.ID)
	c.Detail("scopedViewer", viewerID)
	c.Detail("auditCheckpoint", checkpoint.ID)
	c.Detail("auditTamperSequence", tamperSequence)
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
	Status   string               `json:"status"`
	Started  time.Time            `json:"started"`
	Steps    []acceptanceStep     `json:"steps"`
	Sections []*acceptanceSection `json:"sections"`
	Versions map[string]any       `json:"versions"`
	Details  map[string]string    `json:"details,omitempty"`
}

func writeAcceptanceJSON(path string, report *acceptanceReport) error {
	versions := make(map[string]any, len(report.Versions))
	for name, document := range report.Versions {
		versions[name] = document
	}
	document := acceptanceReportJSON{
		Status:   report.result(),
		Started:  report.Started,
		Steps:    report.Steps,
		Sections: report.Sections,
		Versions: versions,
		Details:  report.Details,
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0o644)
}
