package httpapi

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// decidedIdentityPolicies is the accepted #142 decision matrix. Every row must be
// recorded in ADR-0012 with its policy; the route contract separately proves the
// OpenAPI security declarations and adapter guards match those decisions.
func decidedIdentityPolicies() map[string]string {
	return map[string]string{
		"GET /api/v1/nodes":                                           "Read",
		"POST /api/v1/nodes":                                          "Write",
		"GET /api/v1/nodes/{nodeId}":                                  "Read",
		"GET /api/v1/agents":                                          "Read",
		"GET /api/v1/agents/{agentId}":                                "Read",
		"POST /api/v1/agents/{agentId}/revoke":                        "Write",
		"GET /api/v1/agents/{agentId}/capabilities":                   "Read",
		"POST /api/v1/agents/{agentId}/capabilities":                  "Write",
		"POST /api/v1/agents/enrollments":                             "Write",
		"POST /api/v1/agents/enrollments/{enrollmentId}/revoke":       "Write",
		"POST /api/v1/agents/{agentId}/rotate-credential":             "Rotate",
		"GET /api/v1/collection-policies":                             "Read",
		"POST /api/v1/collection-policies":                            "Write",
		"GET /api/v1/collection-policies/{policyId}":                  "Read",
		"PUT /api/v1/collection-policies/{policyId}":                  "Write",
		"GET /api/v1/nodes/{nodeId}/collection-policy":                "Read",
		"GET /api/v1/nodes/{nodeId}/collectors":                       "Read",
		"GET /api/v1/nodes/{nodeId}/discovery":                        "Read",
		"GET /api/v1/nodes/{nodeId}/discovery/{project}":              "Read",
		"POST /api/v1/nodes/{nodeId}/discovery/{project}/transitions": "Write",
		"POST /api/v1/nodes/{nodeId}/telemetry/baselines/reset":       "Write",
		"GET /api/v1/events":                                          "Read",
		"GET /api/v1/tasks":                                           "Read",
		"POST /api/v1/tasks":                                          "Write",
		"GET /api/v1/tasks/{taskId}":                                  "Read",
		"POST /api/v1/tasks/{taskId}/cancel":                          "Write",
		"POST /api/v1/plans":                                          "Write",
		"GET /api/v1/plans/{planId}":                                  "Read",
		"POST /api/v1/plans/{planId}/approval":                        "Approval",
		"POST /api/v1/nodes/{nodeId}/logs/query":                      "Read",
		"GET /api/v1/nodes/{nodeId}/logs/stream":                      "Read",
		"GET /api/v1/nodes/{nodeId}/log-sources":                      "Read",
		"POST /api/v1/nodes/{nodeId}/log-sources":                     "Write",
		"DELETE /api/v1/nodes/{nodeId}/log-sources/{sourceId}":        "Write",
		"POST /mcp":                          "Call",
		"DELETE /mcp":                        "Terminate",
		"GET /api/v1/nodes/{nodeId}/metrics": "Read",
	}
}

func checkIdentityMatrix(document string) error {
	expected := decidedIdentityPolicies()
	for _, line := range strings.Split(document, "\n") {
		if !strings.HasPrefix(line, "|") || strings.HasPrefix(line, "| Method ") || strings.HasPrefix(line, "| ---") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 6 || fields[5] != "" || strings.TrimSpace(fields[3]) == "" || strings.TrimSpace(fields[4]) == "" {
			return fmt.Errorf("incomplete decision row %q", line)
		}
		key := strings.TrimSpace(fields[1])
		policy, ok := expected[key]
		if !ok || strings.TrimSpace(fields[2]) != policy {
			return fmt.Errorf("unexpected, duplicate or misclassified identity row %q", line)
		}
		delete(expected, key)
	}
	if len(expected) != 0 {
		return fmt.Errorf("missing identity rows %v", expected)
	}
	return nil
}

func TestRouteContractIdentityMatrix(t *testing.T) {
	data, err := os.ReadFile("../../../docs/adr/ADR-0012-request-identities.md")
	if err != nil {
		t.Fatal(err)
	}
	document := string(data)
	if err := checkIdentityMatrix(document); err != nil {
		t.Fatal(err)
	}
	known := knownRouteGaps(t)
	for key := range decidedIdentityPolicies() {
		for gap := range known {
			if gap.key == key {
				t.Fatalf("#142 decision %s is still listed as an unresolved route gap", key)
			}
		}
	}
	const row = "| GET /api/v1/nodes | Read | nodes list | nodes.read |"
	for name, invalid := range map[string]string{
		"missing":   "",
		"duplicate": row + "\n" + row,
		"method":    strings.Replace(row, "GET", "POST", 1),
		"path":      strings.Replace(row, "/nodes", "/agents", 1),
		"policy":    strings.Replace(row, "Read", "Write", 1),
		"scope":     strings.Replace(row, "nodes.read", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if checkIdentityMatrix(invalid) == nil {
				t.Fatal("invalid identity matrix accepted")
			}
		})
	}
}
