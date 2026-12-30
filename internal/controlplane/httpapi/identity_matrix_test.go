package httpapi

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Only conflicts between two guards and the missing MCP DELETE belong to #142.
// A missing REST handler or an undocumented REST route has a separate owner.
func identityPolicy(gap routeGap) (string, error) {
	const mcpGuard = "agentSignature|bearerAuth|sessionCookie"
	switch gap.key {
	case "POST /mcp":
		if gap.declared == "sessionCookie" && gap.guard == mcpGuard {
			return "Call", nil
		}
	case "DELETE /mcp":
		if gap.declared == "-" && gap.guard == mcpGuard {
			return "Terminate", nil
		}
	case "POST /api/v1/agents/{agentId}/rotate-credential":
		if gap.declared == mcpGuard && gap.guard == "agentSignature" {
			return "Rotate", nil
		}
	default:
		if gap.guard == "-" || gap.declared == "-" {
			return "", nil
		}
		if gap.declared == "bearerAuth|sessionCookie" && gap.guard == "sessionCookie" {
			switch {
			case strings.HasPrefix(gap.key, "GET "), gap.key == "POST /api/v1/nodes/{nodeId}/logs/query":
				return "Read", nil
			case gap.key == "POST /api/v1/plans/{planId}/approval":
				return "Approval", nil
			default:
				return "Write", nil
			}
		}
	}
	return "", fmt.Errorf("unreviewed identity alternatives for %s", gap.key)
}

func checkIdentityMatrix(document string, gaps map[routeGap]string) error {
	expected := map[string]string{}
	for gap := range gaps {
		policy, err := identityPolicy(gap)
		if err != nil {
			return err
		}
		if policy != "" {
			if _, exists := expected[gap.key]; exists {
				return fmt.Errorf("ambiguous inventory entry %s", gap.key)
			}
			expected[gap.key] = policy
		}
	}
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
	if err := checkIdentityMatrix(document, knownRouteGaps(t)); err != nil {
		t.Fatal(err)
	}

	// Keep the negative controls independent of which gaps have since been resolved.
	gap := routeGap{key: "GET /api/v1/nodes", declared: "bearerAuth|sessionCookie", guard: "sessionCookie"}
	gaps := map[routeGap]string{gap: "M08/#3"}
	const row = "| GET /api/v1/nodes | Read | nodes list | nodes.read |"
	if err := checkIdentityMatrix(row, gaps); err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]string{
		"missing":   "",
		"duplicate": row + "\n" + row,
		"method":    strings.Replace(row, "GET", "POST", 1),
		"path":      strings.Replace(row, "/nodes", "/agents", 1),
		"policy":    strings.Replace(row, "Read", "Write", 1),
		"scope":     strings.Replace(row, "nodes.read", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if checkIdentityMatrix(invalid, gaps) == nil {
				t.Fatal("invalid identity matrix accepted")
			}
		})
	}
	gap.guard = "bearerAuth"
	if checkIdentityMatrix(row, map[routeGap]string{gap: "M08/#3"}) == nil {
		t.Fatal("changed authentication guard accepted")
	}
}
