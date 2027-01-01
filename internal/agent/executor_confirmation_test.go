package agent_test

import (
	"context"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// testWriteGate grants a syntactically complete permit so executor unit tests can exercise the
// post-confirmation host path. The real TaskLoop gate and helper validate the binding.
type testWriteGate struct{}

func (testWriteGate) ConfirmWrite(_ context.Context, request agent.WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	return adapters.WriteConfirmation{
		ConfirmationID: "test-confirmation",
		BindingDigest:  "sha256:" + strings.Repeat("a", 64),
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
		AuditID:        "audit-test",
		Attempt:        1,
		SubOperation:   request.SubOperation,
		ResourceIDs:    append([]string(nil), request.ResourceIDs...),
	}, nil
}

type confirmedExecutor struct {
	inner agent.TaskExecutor
}

func (e confirmedExecutor) Execute(ctx context.Context, task generated.Task, progress agent.ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	return e.inner.Execute(agent.WithWriteConfirmationGate(ctx, testWriteGate{}), task, progress)
}

func withTestConfirmation(executor agent.TaskExecutor) agent.TaskExecutor {
	return confirmedExecutor{inner: executor}
}
