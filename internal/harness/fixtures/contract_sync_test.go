package fixtures

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// The harness fixtures must describe the published contract, not a hand-written
// approximation of it. These tests read the committed, generated bundle that
// Issue #3 produces and compare the fixture vocabulary against it. A contract
// change therefore fails here instead of leaving a fixture that exercises a shape
// the product no longer uses.

// bundlePath is the committed, resolved contract bundle.
func bundlePath(t *testing.T) string {
	t.Helper()

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}

	return filepath.Join(root, "contracts", "generated", "fleetops.v1.bundle.json")
}

type bundleSchema struct {
	Enum []string `json:"enum"`
}

type bundleDocument struct {
	Components struct {
		Schemas map[string]bundleSchema `json:"schemas"`
	} `json:"components"`
}

func loadBundle(t *testing.T) bundleDocument {
	t.Helper()

	body, err := os.ReadFile(bundlePath(t))
	if err != nil {
		t.Fatalf("read contract bundle: %v", err)
	}

	var doc bundleDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode contract bundle: %v", err)
	}

	return doc
}

// TestMCPRevisionsMatchTheContract ties the conformance table to the published
// protocol revisions.
func TestMCPRevisionsMatchTheContract(t *testing.T) {
	t.Parallel()

	doc := loadBundle(t)
	schema, ok := doc.Components.Schemas["McpProtocolRevision"]
	if !ok {
		t.Fatal("the bundle has no McpProtocolRevision schema")
	}

	for _, revision := range []string{MCPProtocol2026, MCPProtocol2025} {
		if !containsValue(schema.Enum, revision) {
			t.Errorf("fixture revision %q is not in the published enum %v", revision, schema.Enum)
		}
	}
	if len(schema.Enum) != 2 {
		t.Errorf("published revisions = %v, want exactly the two supported values", schema.Enum)
	}
}

// TestMCPVectorsUsePublishedRevisions ensures no vector exercises a revision the
// contract does not publish, apart from the deliberate unsupported-revision case.
func TestMCPVectorsUsePublishedRevisions(t *testing.T) {
	t.Parallel()

	for _, vector := range MCPVectors() {
		if vector.Revision == "" {
			continue
		}
		if vector.Name == "unsupported-revision-is-refused" {
			// The point of this vector is an invalid revision.
			continue
		}
		if vector.Revision != MCPProtocol2026 && vector.Revision != MCPProtocol2025 {
			t.Errorf("vector %s uses unpublish revision %q", vector.Name, vector.Revision)
		}
	}
}

// TestPrincipalKindsMatchTheContract ties the authorization matrix to the shared
// principal vocabulary.
func TestPrincipalKindsMatchTheContract(t *testing.T) {
	t.Parallel()

	published := make(map[string]bool, len(contract.PrincipalKindValues))
	for _, kind := range contract.PrincipalKindValues {
		published[string(kind)] = true
	}

	for _, row := range AuthorizationMatrix() {
		if !published[string(row.Principal.Kind)] {
			t.Errorf("row %s uses principal kind %q, which the contract does not publish", row.Name, row.Principal.Kind)
		}
	}
}

// TestMCPRejectionCodesMatchTheContract ensures every rejection code a vector
// expects is one the published vocabulary defines.
func TestMCPRejectionCodesMatchTheContract(t *testing.T) {
	t.Parallel()

	published := make(map[string]bool, len(contract.MCPRequestRejectionCodeValues))
	for _, code := range contract.MCPRequestRejectionCodeValues {
		published[string(code)] = true
	}

	for _, vector := range MCPVectors() {
		if vector.ExpectedRejection == "" {
			continue
		}
		if !published[vector.ExpectedRejection] {
			t.Errorf("vector %s expects rejection %q, which the contract does not publish",
				vector.Name, vector.ExpectedRejection)
		}
	}
}

// TestMCPVectorsSendRequiredHeaders proves each accepted vector actually carries
// the routing metadata the contract requires, so a passing replay means
// something.
func TestMCPVectorsSendRequiredHeaders(t *testing.T) {
	t.Parallel()

	for _, vector := range MCPVectors() {
		if vector.ExpectedStatus != 200 || vector.Revision != MCPProtocol2026 {
			continue
		}
		if !vector.RoutingHeaders {
			t.Errorf("vector %s expects success over 2026-07-28 without the required Mcp-Method header", vector.Name)
		}
	}
}

func containsValue(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}

	return false
}
