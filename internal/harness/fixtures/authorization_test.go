package fixtures_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/harness/fixtures"
)

// TestAuthorizationMatrixDecisions executes every row against the real domain permission and
// scope decision, rather than only checking the table's shape.
func TestAuthorizationMatrixDecisions(t *testing.T) {
	t.Parallel()

	matrix := fixtures.AuthorizationMatrix()
	if len(matrix) == 0 {
		t.Fatal("authorization matrix is empty")
	}
	for _, row := range matrix {
		decision, reason := fixtures.DecideAuthorization(row)
		if decision != row.Expected {
			t.Errorf("%s: decision = %s (reason %q), want %s", row.Name, decision, reason, row.Expected)
		}
		if decision == fixtures.Deny && reason == "" {
			t.Errorf("%s: denied row has no stable reason", row.Name)
		}
	}
}
