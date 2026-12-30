package integration

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/mcp"
)

func exerciseMetricHistory(ctx context.Context, t *testing.T, c *caseRecorder, base, agentID string,
	key identity.KeyPair, nodeID, otherID generated.NodeID, owner, signed *mcpProbe, sessionID string) {
	t.Helper()
	stamp := time.Now().UTC().Truncate(time.Second)
	category := generated.MetricCategoryNetwork
	batch := generated.MetricBatch{
		BatchID: generated.BatchID(uuid.NewString()), NodeID: nodeID,
		AgentID: generated.AgentIdentityID(agentID), Tier: generated.UploadTierNormal,
	}
	for i, label := range []string{"private-interface-a", "private-interface-b"} {
		batch.Samples = append(batch.Samples, generated.MetricSample{
			SampleID: uuid.NewString(), SeriesKey: "network.received_bytes",
			Kind: generated.MetricKindCounter, Category: &category, Unit: generated.MetricUnitBytes,
			Value: float64(i + 1), Labels: map[string]string{"interface": label},
			SampledAt: stamp.Add(time.Duration(i-1) * time.Second),
		})
	}
	status, _ := signedAgentREST(ctx, t, base, agentID, key, "/api/v1/agent/metrics/batches", batch)
	c.Require(status == http.StatusOK, "signed metric upload returned %d", status)

	headers := mcpHeaders(mock.MCPRevision2026, "tools/call", mcp.ToolGetNodeMetrics)
	compat := map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025, mock.HeaderSessionID: sessionID}
	call := func(id int, probe *mcpProbe, revision map[string]string, target generated.NodeID) map[string]any {
		resp := probe.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, id, "tools/call", map[string]any{
			"name": mcp.ToolGetNodeMetrics,
			"arguments": map[string]any{
				"node_id": target, "from": stamp.Add(-time.Second).Format(time.RFC3339),
				"to": stamp.Format(time.RFC3339), "categories": []string{"network"}, "limit": 2,
			},
		}), revision)
		c.Require(resp.status == http.StatusOK, "metric tool request %d returned %d", id, resp.status)
		c.Require(!bytes.Contains(resp.payload, []byte("private-interface")), "raw metric label leaked")
		return mcpResultMap(c, decodeMCPEnvelope(c, resp, "metric history"), "metric history")
	}
	for i, result := range []map[string]any{
		call(71, owner, headers, nodeID), call(72, owner, compat, nodeID), call(73, signed, headers, nodeID),
	} {
		content, _ := result["structuredContent"].(map[string]any)
		points, _ := content["points"].([]any)
		c.Require(result["isError"] != true && content["node_id"] == string(nodeID) &&
			content["untrusted"] == true && content["truncated"] == false && len(points) == 2,
			"metric history %d did not return both observations", i)
		for j, raw := range points {
			point, _ := raw.(map[string]any)
			c.Require(point["series_key"] == "network.received_bytes" && point["kind"] == "counter" &&
				point["value"] == float64(j+1) && point["dimension"] == float64(j+1) &&
				point["sampled_at"] == batch.Samples[j].SampledAt.Format(time.RFC3339),
				"metric history %d point %d lost its identity, value or source time", i, j)
		}
	}
	denied := call(74, signed, headers, otherID)
	c.Require(denied["isError"] == true && denied["structuredContent"] == nil, "cross-node metric read succeeded")
	c.Step("signed raw samples read through 2026 and 2025 MCP, dimensions distinct, labels withheld, cross-node Agent denied")
}
