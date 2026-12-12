package integration

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/harness/fixtures"
)

// TestCrossModuleVerticalSlice is the acceptance check for Issue #53 itself: one
// workflow drives a first-enrollment vertical slice from an empty database.
//
// It is skipped with an explicit reason until the modules it composes exist. The
// skip is recorded in the report so the gap is visible in every run, rather than
// silently passing. When #8, #9, #10 and #16 land, remove the skip.
func TestCrossModuleVerticalSlice(t *testing.T) {
	c := newCase(t, "cross-module-vertical-slice", "e2e", "#53", "",
		"Setup -> login -> enrollment -> telemetry -> inventory -> MCP read -> dry run -> approval -> execute -> audit -> export -> revoke")

	c.Skip("pending #8/#9/#10/#16: the enrollment, telemetry, inventory and task pipeline modules are not merged yet; " +
		"this case is the executable form of the Issue #53 acceptance criterion and turns green when they land")
}

// TestAuthorizationNegativeMatrix is the acceptance check for the multi-user and
// multi-Agent authorization matrix.
//
// The matrix itself is a shared fixture, so this case already validates its shape
// and records every decision it will assert. Executing the decisions needs #31.
func TestAuthorizationNegativeMatrix(t *testing.T) {
	c := newCase(t, "evidence-export-matrix", "authz", "#31", "identity.7",
		"the multi-user and multi-Agent authorization matrix is structurally complete and denial-heavy")

	matrix := fixtures.AuthorizationMatrix()
	c.Require(len(matrix) > 0, "the authorization matrix must not be empty")

	deny := 0
	allow := 0
	for _, row := range matrix {
		if row.Name == "" {
			c.Fail("an authorization row has no name")
		}
		if row.Invariant == "" {
			c.Fail("row %s has no invariant", row.Name)
		}
		if row.Expected == fixtures.Deny {
			deny++
		} else {
			allow++
		}
	}

	c.Detail("rows", len(matrix))
	c.Detail("deny", deny)
	c.Detail("allow", allow)
	// A matrix that is mostly "allow" does not test authorization. The negative
	// rows are the ones that matter.
	c.Require(deny > allow, "matrix has %d deny and %d allow rows; it must be denial-heavy", deny, allow)
	c.Step("matrix has %d rows (%d deny, %d allow)", len(matrix), deny, allow)

	c.Skip("pending #31: the authorizer is not merged, so the matrix is validated but not executed")
}

// TestDuplicateTaskSubmissionReturnsOriginal covers execution invariant 7 with
// the datastore double that already exists.
func TestDuplicateTaskSubmissionReturnsOriginal(t *testing.T) {
	c := newCase(t, "duplicate-plan-submission-returns-original-task", "e2e", "#42", "execution.7",
		"a duplicate submission of one Plan ID returns the original task instead of creating a second")

	c.Skip("pending #42: the immutable plan and execution pipeline is not merged yet")
}

// TestApprovalFingerprintChangeInvalidatesApproval covers execution invariant 5.
func TestApprovalFingerprintChangeInvalidatesApproval(t *testing.T) {
	c := newCase(t, "fingerprint-change-invalidates-approval", "e2e", "#42", "execution.5",
		"a material plan change invalidates the existing approval")

	c.Skip("pending #42/#43: plan fingerprints and approvals are not merged yet")
}

// TestUnknownExecutionResultIsReconciled covers execution invariant 8.
func TestUnknownExecutionResultIsReconciled(t *testing.T) {
	c := newCase(t, "unknown-result-reconciled", "e2e", "#43", "execution.8",
		"an uncertain result becomes Unknown and is reconciled, never blindly retried")

	c.Skip("pending #43: the Unknown reconciliation workflow is not merged yet")
}

// TestRevocationCancelsPendingTasks covers identity invariant 8.
func TestRevocationCancelsPendingTasks(t *testing.T) {
	c := newCase(t, "revocation-cancels-pending", "e2e", "#31", "identity.8",
		"a permission revocation immediately cancels pending tasks")

	c.Skip("pending #20/#31: the task engine and immediate revocation are not merged yet")
}

// TestMCPAuthorizationRecheckedOnCall covers the MCP re-checking invariant.
func TestMCPAuthorizationRecheckedOnCall(t *testing.T) {
	c := newCase(t, "recheck-on-call", "mcp", "#34", "mcp.1",
		"every MCP call is authorized again server-side; list filtering is not authorization")

	c.Skip("pending #35: #34 landed the MCP transport, but re-authorizing a real tool call needs " +
		"the Tools/Resources surface and its dynamic filtering from #35")
}

// TestPrincipalSeparation covers identity invariant 1 at the harness level: the
// matrix must never treat a service identity as a human user.
func TestPrincipalSeparation(t *testing.T) {
	c := newCase(t, "principal-separation", "authz", "#8", "identity.1",
		"human, Agent and service principals are distinct in the authorization matrix")

	matrix := fixtures.AuthorizationMatrix()
	kinds := make(map[string]int)
	for _, row := range matrix {
		kinds[string(row.Principal.Kind)]++
		if row.Principal.Kind == "" {
			c.Fail("row %s has no principal kind", row.Name)
		}
	}
	c.Detail("principalKinds", kinds)
	c.Require(len(kinds) >= 3, "the matrix must cover human, agent and service principals, got %d kinds", len(kinds))
	c.Step("matrix covers %d principal kinds", len(kinds))
	c.Pass()
}

// TestAgentPermissionCeiling covers identity invariant 3 structurally.
func TestAgentPermissionCeiling(t *testing.T) {
	c := newCase(t, "agent-permission-ceiling", "authz", "#31", "identity.3",
		"every Agent row in the matrix names an owning user so the ceiling is testable")

	matrix := fixtures.AuthorizationMatrix()
	agents := 0
	for _, row := range matrix {
		if row.Principal.Kind != fixtures.Agent {
			continue
		}
		agents++
		if row.Principal.Owner == "" {
			c.Fail("agent row %s has no owning user", row.Name)
		}
	}
	c.Require(agents > 0, "the matrix must include at least one Agent principal")
	c.Step("%d Agent rows declare an owning user", agents)
	c.Pass()
}

// TestResourceScopeMatrix covers identity invariant 4 structurally.
func TestResourceScopeMatrix(t *testing.T) {
	c := newCase(t, "resource-scope-matrix", "authz", "#31", "identity.4",
		"the matrix contains an out-of-scope read that must be denied")

	found := false
	for _, row := range fixtures.AuthorizationMatrix() {
		if row.Action == "resource.read" && row.Expected == fixtures.Deny {
			found = true

			break
		}
	}
	c.Require(found, "the matrix has no denied out-of-scope read")
	c.Step("matrix contains a denied out-of-scope read")
	c.Pass()
}

// TestGraphBothEndpoints covers identity invariant 5 structurally.
func TestGraphBothEndpoints(t *testing.T) {
	c := newCase(t, "graph-both-endpoints", "authz", "#41", "identity.5",
		"the matrix contains a relationship denied because one endpoint is unauthorized")

	found := false
	for _, row := range fixtures.AuthorizationMatrix() {
		if row.Action == "graph.relationship.read" && row.Expected == fixtures.Deny {
			found = true

			break
		}
	}
	c.Require(found, "the matrix has no denied relationship read")
	c.Step("matrix contains a denied relationship visibility case")
	c.Pass()
}
