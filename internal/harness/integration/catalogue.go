// Package integration is the executable integration-harness suite.
//
// It runs via `make integration` and via the `integration` job in the required CI
// workflow. Every case writes its result into the shared report, so a failing
// case still leaves redacted logs, a JUnit document and a summary behind.
//
// Cases that need a module another Issue still owns are reported as skipped with
// that Issue named. They become executable the moment the module lands, and the
// report never presents them as passing.
//
// This non-test file holds the catalogue so the catalogue and the registry in
// package fixtures share one source of truth rather than two documents that drift.
package integration

// Catalogue lists every case id the suite reports, including cases that are
// currently skipped.
//
// The threat-model registry may only reference ids from this list, and TestMain
// verifies that every entry here was actually reported. A case that is renamed,
// removed or silently dropped therefore fails the run instead of quietly reducing
// coverage.
func Catalogue() []string {
	return []string{
		"authz/agent-permission-ceiling",
		"authz/evidence-export-matrix",
		"authz/graph-both-endpoints",
		"authz/principal-separation",
		"authz/resource-scope-matrix",
		"authz/task-read-scope-before-pagination",
		"e2e/agent-startup-signed-task",
		"e2e/agent-write-confirmation",
		"e2e/cross-module-vertical-slice",
		"e2e/disable-user-stops-tasks",
		"e2e/duplicate-plan-submission-returns-original-task",
		"e2e/enrollment-bootstrap",
		"e2e/fingerprint-change-invalidates-approval",
		"e2e/node-metrics-query",
		"e2e/package-update-read-and-plan",
		"e2e/revocation-cancels-pending",
		"e2e/unknown-result-reconciled",
		"fault/control-plane-restart-preserves-accepted-work",
		"fault/duplicate-delivery-idempotent",
		"fault/network-reset-is-retryable",
		"fixtures/threat-model-registry",
		"mcp/compatibility-session-handshake",
		"mcp/cross-revision-conformance",
		"mcp/legacy-transport-is-refused",
		"mcp/product-transport",
		"mcp/recheck-on-call",
		"mock/oidc-issuer-and-code-binding",
		"redaction/artifacts-contain-no-registered-secret",
		"store/busy-writer-is-retried-and-bounded",
		"store/disk-full-fails-closed",
		"store/restart-recovers-committed-records",
		"topology/agent-and-controlplane-separate-databases",
		"topology/baseline-services",
		"topology/agent-restart-preserves-local-state",
		"topology/real-binaries-restart",
	}
}

// catalogueSet converts the catalogue to a lookup set.
func catalogueSet() map[string]bool {
	ids := Catalogue()
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}

	return set
}
