package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
)

// TestNodeMetricsQuery proves the #216 human metrics query over the real Control Plane binary,
// signed Agent uploads and a real browser session: closed UTC window matching, exact labels and
// series filters, stable two-page continuation through an opaque public cursor, invalid/cross
// query cursor refresh, empty pages and refusal of signed Agent credentials.
func TestNodeMetricsQuery(t *testing.T) {
	c := newCase(t, "node-metrics-query", "e2e", "#216", "identity.4",
		"the real Control Plane serves paginated human metric rollups and refuses Agent credentials")

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("the node metrics query needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}
	ctx, cancel := timeoutContext(t, 4*time.Minute)
	defer cancel()
	topo := startTopology(ctx, t, topology.Options{BinariesDir: binaries})
	topo.AppendControlPlaneArgs("-secure-cookies=false")
	if err := topo.StartControlPlane(ctx); err != nil {
		c.Fail("start the real Control Plane: %v", err)
	}
	base := topo.ControlPlaneURL()
	if err := waitForHTTPStatus(ctx, base+"/api/v1/health/live", 20*time.Second); err != nil {
		c.Fail("Control Plane did not become live: %v", err)
	}
	browser := bootstrapOwnerSession(ctx, t, c, topo, base)
	node := createMCPNode(ctx, c, browser, "metrics-node", "node-metrics-create")
	agentID, agentKey := enrollMCPAgent(ctx, t, c, topo, browser, node.ID, binaries, base)

	stamp := time.Now().UTC().Truncate(time.Second)
	firstEnd := stamp.Add(-10 * time.Minute)
	secondEnd := stamp.Add(-20 * time.Minute)
	category := generated.MetricCategoryBasic
	batch := generated.MetricBatch{
		BatchID: generated.BatchID(uuid.NewString()), NodeID: node.ID,
		AgentID: generated.AgentIdentityID(agentID), Tier: generated.UploadTierNormal,
		Samples: []generated.MetricSample{{
			SampleID: uuid.NewString(), SeriesKey: "system.cpu.usage_percent",
			Kind: generated.MetricKindGauge, Category: &category, Unit: generated.MetricUnitPercent,
			Value: 1, SampledAt: stamp,
		}},
		Aggregates: []generated.MetricBatchItem{
			metricRollup("system.network.received_bytes", generated.MetricKindCounter, generated.MetricUnitBytesPerSecond,
				map[string]string{"interface": "eth0"}, firstEnd),
			metricRollup("system.network.received_bytes", generated.MetricKindCounter, generated.MetricUnitBytesPerSecond,
				map[string]string{"interface": "eth1"}, firstEnd),
			metricRollup("system.network.received_bytes", generated.MetricKindCounter, generated.MetricUnitBytesPerSecond,
				map[string]string{"interface": "eth0"}, secondEnd),
			metricRollup("disk.usage", generated.MetricKindGauge, generated.MetricUnitPercent,
				map[string]string{"mount": "/"}, firstEnd),
			metricRollup("disk.usage", generated.MetricKindGauge, generated.MetricUnitPercent,
				map[string]string{"mount": "/data"}, firstEnd),
			metricRollup("systemd.unit.active_state", generated.MetricKindState, generated.MetricUnitCount,
				map[string]string{"unit": "nginx.service"}, firstEnd),
			metricRollup("systemd.unit.active_state", generated.MetricKindState, generated.MetricUnitCount,
				map[string]string{"unit": "certbot.service"}, firstEnd),
		},
	}
	if status, raw := signedAgentREST(ctx, t, base, agentID, agentKey, "/api/v1/agent/metrics/batches", batch); status != http.StatusOK {
		c.Fail("signed metric aggregate upload returned %d: %s", status, problemText(raw))
	}

	window := url.Values{}
	window.Set("from", secondEnd.Add(-time.Minute).Format(time.RFC3339))
	window.Set("to", firstEnd.Add(time.Minute).Format(time.RFC3339))
	window.Set("series", "system.network.received_bytes")
	window.Set("labels", `{"interface":"eth0"}`)
	window.Set("limit", "1")
	window.Set("order", "desc")
	status, raw, err := browser.do(ctx, http.MethodGet, "/api/v1/nodes/"+string(node.ID)+"/metrics?"+window.Encode(), nil, "")
	c.Require(err == nil && status == http.StatusOK, "metrics first page: status=%d err=%v body=%s", status, err, problemText(raw))
	var first generated.NodeMetricList
	c.Require(decodeAcceptance(c, raw, &first, "metrics first page"), "decode first metrics page")
	c.Require(len(first.Items) == 1 && first.Items[0].WindowEnd.Equal(firstEnd) &&
		first.Items[0].Labels["interface"] == "eth0" && first.PageInfo.HasMore &&
		first.PageInfo.NextCursor != nil && *first.PageInfo.NextCursor != "",
		"first metrics page lost its row, dimension or next cursor: %+v", first)
	cursor := string(*first.PageInfo.NextCursor)
	c.Require(strings.HasPrefix(cursor, "mc_") && !strings.Contains(cursor, "eth0") &&
		!strings.Contains(cursor, "interface") && !strings.Contains(cursor, string(batch.BatchID)),
		"public metrics cursor is not opaque: %q", cursor)

	secondQuery := url.Values{}
	secondQuery.Set("cursor", cursor)
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/nodes/"+string(node.ID)+"/metrics?"+secondQuery.Encode(), nil, "")
	c.Require(err == nil && status == http.StatusOK, "metrics continuation: status=%d err=%v body=%s", status, err, problemText(raw))
	var second generated.NodeMetricList
	c.Require(decodeAcceptance(c, raw, &second, "metrics continuation"), "decode metrics continuation")
	c.Require(len(second.Items) == 1 && second.Items[0].WindowEnd.Equal(secondEnd) &&
		!second.PageInfo.HasMore && second.PageInfo.NextCursor == nil,
		"continuation did not reuse the bound filter/window or ended incorrectly: %+v", second)
	c.Step("two pages returned the exact eth0 dimensions in descending window order with an opaque cursor")

	// Drive the real CLI binary against the real Control Plane using the imported browser session.
	baseURL, parseErr := url.Parse(base)
	c.Require(parseErr == nil, "parse Control Plane URL: %v", parseErr)
	var sessionCookie string
	for _, cookie := range browser.client.Jar.Cookies(baseURL) {
		if cookie.Name == "fleetops_session" {
			sessionCookie = cookie.Value
		}
	}
	c.Require(sessionCookie != "", "browser session cookie was not captured for the CLI")
	cliDir := filepath.Join(topo.ScratchDir(), "cli-node-metrics")
	cliEnv := []string{
		"FLEETOPS_CONFIG=" + filepath.Join(cliDir, "config.json"),
		"FLEETOPS_CREDENTIALS=" + filepath.Join(cliDir, "credentials.json"),
		"HOME=" + cliDir,
	}
	cliBinary := filepath.Join(binaries, "fleetopsctl")
	loginExit, loginStdout, loginStderr := runFleetopsctl(ctx, cliBinary, cliEnv, sessionCookie,
		"--server", base, "--output", "json", "login")
	c.Require(loginExit == 0, "CLI login exit=%d stdout=%s stderr=%s", loginExit, loginStdout, loginStderr)
	c.Require(!strings.Contains(loginStdout+loginStderr, sessionCookie), "CLI login output leaked the session cookie")
	if info, statErr := os.Stat(filepath.Join(cliDir, "credentials.json")); statErr != nil || info.Mode().Perm() != 0o600 {
		c.Fail("CLI credential file mode = %v err=%v, want 0600", info, statErr)
	}
	cliMetricsExit, cliMetricsStdout, cliMetricsStderr := runFleetopsctl(ctx, cliBinary, cliEnv, "",
		"--server", base, "--output", "json", "node", "metrics",
		"--from", secondEnd.Add(-time.Minute).Format(time.RFC3339),
		"--to", firstEnd.Add(time.Minute).Format(time.RFC3339),
		"--series", "system.network.received_bytes", "--labels", `{"interface":"eth0"}`,
		"--limit", "1", "--order", "desc", string(node.ID))
	c.Require(cliMetricsExit == 0, "CLI node metrics exit=%d stdout=%s stderr=%s", cliMetricsExit, cliMetricsStdout, cliMetricsStderr)
	var cliPage generated.NodeMetricList
	c.Require(json.Unmarshal([]byte(cliMetricsStdout), &cliPage) == nil && len(cliPage.Items) == 1 &&
		cliPage.Items[0].WindowEnd.Equal(firstEnd) && cliPage.PageInfo.NextCursor != nil,
		"CLI node metrics output lost the page: %s", cliMetricsStdout)
	cliCursor := string(*cliPage.PageInfo.NextCursor)
	cliSecondExit, cliSecondStdout, cliSecondStderr := runFleetopsctl(ctx, cliBinary, cliEnv, "",
		"--server", base, "--output", "json", "node", "metrics", "--cursor", cliCursor, string(node.ID))
	c.Require(cliSecondExit == 0, "CLI continuation exit=%d stdout=%s stderr=%s", cliSecondExit, cliSecondStdout, cliSecondStderr)
	var cliSecond generated.NodeMetricList
	c.Require(json.Unmarshal([]byte(cliSecondStdout), &cliSecond) == nil && len(cliSecond.Items) == 1 &&
		cliSecond.Items[0].WindowEnd.Equal(secondEnd) && !cliSecond.PageInfo.HasMore,
		"CLI continuation lost the second page: %s", cliSecondStdout)
	humanExit, humanStdout, humanStderr := runFleetopsctl(ctx, cliBinary, cliEnv, "",
		"--server", base, "--language", "zh-CN", "node", "metrics",
		"--from", firstEnd.Add(-time.Minute).Format(time.RFC3339),
		"--to", firstEnd.Add(time.Minute).Format(time.RFC3339), string(node.ID))
	c.Require(humanExit == 0 && strings.Contains(humanStdout, "page_info:") &&
		strings.Contains(humanStdout, "system.network.received_bytes"),
		"CLI human output lost rows or page_info: exit=%d stdout=%s stderr=%s", humanExit, humanStdout, humanStderr)
	badCursorExit, badCursorStdout, _ := runFleetopsctl(ctx, cliBinary, cliEnv, "",
		"--server", base, "--output", "json", "node", "metrics", "--cursor", cliCursor+"x", string(node.ID))
	var cliProblem struct {
		Error struct {
			Code     string `json:"code"`
			Recovery string `json:"recovery"`
		} `json:"error"`
	}
	c.Require(badCursorExit != 0 && json.Unmarshal([]byte(badCursorStdout), &cliProblem) == nil &&
		cliProblem.Error.Code == "validation_failed" && cliProblem.Error.Recovery == "refresh_cursor",
		"CLI invalid cursor exit=%d stdout=%s", badCursorExit, badCursorStdout)
	c.Step("real fleetopsctl logged in with the browser session and preserved both metric pages, human page_info and refresh_cursor errors")

	tampered := url.Values{}
	tampered.Set("cursor", cursor+"x")
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/nodes/"+string(node.ID)+"/metrics?"+tampered.Encode(), nil, "")
	c.Require(err == nil && status == http.StatusUnprocessableEntity, "tampered cursor: status=%d err=%v body=%s", status, err, problemText(raw))
	var problem generated.Problem
	c.Require(json.Unmarshal(raw, &problem) == nil && string(problem.Code) == "validation_failed" &&
		problem.Recovery != nil && *problem.Recovery == "refresh_cursor" &&
		!strings.Contains(string(raw), cursor) && !strings.Contains(string(raw), "eth0"),
		"tampered cursor did not return redacted validation_failed/refresh_cursor: %s", raw)
	crossQuery := url.Values{}
	crossQuery.Set("cursor", cursor)
	crossQuery.Set("labels", `{"interface":"eth1"}`)
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/nodes/"+string(node.ID)+"/metrics?"+crossQuery.Encode(), nil, "")
	c.Require(err == nil && status == http.StatusUnprocessableEntity &&
		strings.Contains(string(raw), `"refresh_cursor"`) &&
		!strings.Contains(string(raw), cursor) && !strings.Contains(string(raw), "eth1"),
		"cross-query cursor: status=%d err=%v body=%s", status, err, problemText(raw))
	c.Step("tampered and cross-query cursors returned 422 validation_failed with refresh_cursor")

	all := url.Values{}
	all.Set("from", firstEnd.Format(time.RFC3339))
	all.Set("to", firstEnd.Format(time.RFC3339))
	all.Set("limit", "10")
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/nodes/"+string(node.ID)+"/metrics?"+all.Encode(), nil, "")
	c.Require(err == nil && status == http.StatusOK, "point window metrics: status=%d err=%v body=%s", status, err, problemText(raw))
	var point generated.NodeMetricList
	c.Require(decodeAcceptance(c, raw, &point, "point window metrics"), "decode point window")
	interfaces, mounts, units := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, item := range point.Items {
		if !item.WindowEnd.Equal(firstEnd) {
			c.Fail("point window returned a row with another window_end: %v", item.WindowEnd)
		}
		switch item.Kind {
		case generated.MetricKindState:
			if item.StateValue == nil || *item.StateValue != "active" || item.Transitions == nil || *item.Transitions != 1 {
				c.Fail("state rollup lost state_value/transitions: %+v", item)
			}
		case generated.MetricKindGauge:
			if item.Min == nil || item.Max == nil || item.Avg == nil || item.Last == nil {
				c.Fail("gauge rollup lost min/max/avg/last: %+v", item)
			}
		case generated.MetricKindCounter:
			if item.Delta == nil || item.RatePerSecond == nil {
				c.Fail("counter rollup lost delta/rate_per_second: %+v", item)
			}
		}
		if item.Labels["interface"] != "" {
			interfaces[item.Labels["interface"]] = true
		}
		if item.Labels["mount"] != "" {
			mounts[item.Labels["mount"]] = true
		}
		if item.Labels["unit"] != "" {
			units[item.Labels["unit"]] = true
		}
	}
	c.Require(len(point.Items) == 6 && interfaces["eth0"] && interfaces["eth1"] && mounts["/"] && mounts["/data"] &&
		units["nginx.service"] && units["certbot.service"],
		"same-end rollups were merged or lost: %+v", point.Items)

	empty := url.Values{}
	empty.Set("from", firstEnd.Add(-48*time.Hour).Format(time.RFC3339))
	empty.Set("to", firstEnd.Add(-47*time.Hour).Format(time.RFC3339))
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/nodes/"+string(node.ID)+"/metrics?"+empty.Encode(), nil, "")
	c.Require(err == nil && status == http.StatusOK && strings.Contains(string(raw), `"items":[]`),
		"empty metrics page: status=%d err=%v body=%s", status, err, problemText(raw))
	c.Step("closed point window preserved distinct interfaces, mounts and units; empty page returned []")

	// A signed Agent credential cannot call the human-only metrics route.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/nodes/"+string(node.ID)+"/metrics", nil)
	if err != nil {
		c.Fail("build signed metrics request: %v", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set(identity.HeaderAgentID, agentID)
	if err := identity.SignRequest(agentKey, request, nil, time.Now()); err != nil {
		c.Fail("sign metrics request: %v", err)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		c.Fail("send signed metrics request: %v", err)
	}
	_ = response.Body.Close()
	c.Require(response.StatusCode == http.StatusUnauthorized, "signed Agent metrics request returned %d, want 401", response.StatusCode)
	c.Step("signed Agent credentials were refused on the human metrics route")
	c.Pass()
}

func metricRollup(series string, kind generated.MetricKind, unit generated.MetricUnit, labels map[string]string, end time.Time) generated.MetricBatchItem {
	item := generated.MetricBatchItem{
		SeriesKey: series, Kind: kind, Unit: unit, Labels: labels,
		WindowStart: end.Add(-time.Minute), WindowEnd: end, SampleCount: 2,
	}
	switch kind {
	case generated.MetricKindGauge:
		minimum, maximum, average, last := 40.0, 44.0, 42.0, 43.0
		item.Min, item.Max, item.Avg, item.Last = &minimum, &maximum, &average, &last
	case generated.MetricKindCounter:
		delta, rate := 10.0, 0.2
		item.Delta, item.RatePerSecond = &delta, &rate
	case generated.MetricKindState:
		state := "active"
		transitions := int64(1)
		item.StateValue, item.Transitions = &state, &transitions
	}
	return item
}

func runFleetopsctl(ctx context.Context, binary string, env []string, stdin string, args ...string) (int, string, string) {
	command := exec.CommandContext(ctx, binary, args...)
	baseEnv := make([]string, 0, len(os.Environ())+len(env))
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "FLEETOPS_") || strings.HasPrefix(entry, "LANG=") || strings.HasPrefix(entry, "LC_") {
			continue
		}
		baseEnv = append(baseEnv, entry)
	}
	command.Env = append(append([]string{}, baseEnv...), env...)
	if stdin != "" {
		command.Stdin = strings.NewReader(stdin + "\n")
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	exit := 0
	if err != nil {
		exit = 1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exit = exitErr.ExitCode()
		}
	}
	return exit, stdout.String(), stderr.String()
}
