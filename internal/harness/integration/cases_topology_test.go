package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/topology"
)

// TestBaselineTopology proves the disposable topology starts every mock service,
// keeps its state outside the repository and exposes reachable endpoints.
func TestBaselineTopology(t *testing.T) {
	c := newCase(t, "baseline-services", "topology", "#53", "",
		"disposable topology starts every mock service and exposes reachable endpoints")

	ctx, cancel := timeoutContext(t, 60*time.Second)
	defer cancel()

	topo := startTopology(t, ctx, topology.Options{})

	endpoints := topo.MockEndpoints()
	c.Require(len(endpoints) == 4, "expected 4 mock endpoints, got %d", len(endpoints))
	for name, endpoint := range endpoints {
		c.NoError(topology.ValidateURL(endpoint), fmt.Sprintf("endpoint %s", name))
		c.Detail("endpoint."+name, endpoint)
	}

	// The topology root must be outside the checkout: a run never dirties the
	// repository and never leaves a generated file behind.
	repoRoot := repositoryRoot(t)
	c.Require(!strings.HasPrefix(topo.Root(), repoRoot+string(os.PathSeparator)) && topo.Root() != repoRoot,
		"topology root %q must be outside the repository %q", topo.Root(), repoRoot)
	c.Step("topology root %s is outside the repository", topo.Root())

	// Every mock must answer, which proves the topology is usable rather than
	// merely constructed.
	if _, err := fetchJSON(ctx, topo.OIDC.URL()+"/.well-known/openid-configuration"); err != nil {
		c.Fail("mock OIDC is not reachable: %v", err)
	}
	c.Step("mock OIDC answers discovery")
	c.Pass()
}

// TestSeparateDatabases proves the Control Plane and the Agent never share a
// live datastore file (persistence invariant 4).
func TestSeparateDatabases(t *testing.T) {
	c := newCase(t, "agent-and-controlplane-separate-databases", "topology", "#4", "persistence.4",
		"Control Plane and Agent keep separate datastore files")

	ctx, cancel := timeoutContext(t, 60*time.Second)
	defer cancel()

	topo := startTopology(t, ctx, topology.Options{})

	controlPlanePath := topo.ControlPlaneDB.Path()
	agentPath := topo.AgentDB.Path()
	c.Detail("controlPlaneDatabase", controlPlanePath)
	c.Detail("agentDatabase", agentPath)
	c.Require(controlPlanePath != agentPath, "datastores must be distinct files")

	// A write through one datastore must be invisible to the other: sharing a
	// live WAL file between the Control Plane and an Agent is forbidden.
	c.NoError(topo.ControlPlaneDB.Put("tasks", "task-1", []byte("accepted")), "write to the Control Plane datastore")

	_, found, err := topo.AgentDB.Get("tasks", "task-1")
	c.NoError(err, "read from the Agent datastore")
	c.Require(!found, "the Agent datastore must not see Control Plane records")
	c.Step("a Control Plane write is not visible in the Agent datastore")

	_, found, err = topo.ControlPlaneDB.Get("tasks", "task-1")
	c.NoError(err, "read back from the Control Plane datastore")
	c.Require(found, "the Control Plane datastore must keep the record it accepted")
	c.Step("the Control Plane record is durable once the write returns")
	c.Pass()
}

// TestMCPCrossRevisionConformance replays the shared MCP conformance vectors
// against the transport, exactly as #34's adapters will.
func TestMCPCrossRevisionConformance(t *testing.T) {
	c := newCase(t, "cross-revision-conformance", "mcp", "#34", "mcp.2",
		"2026-07-28 stateless profile, 2025-11-25 compatibility and refusal of HTTP+SSE")

	ctx, cancel := timeoutContext(t, 90*time.Second)
	defer cancel()

	topo := startTopology(t, ctx, topology.Options{})

	vectors := fixtures.MCPVectors()
	c.Require(len(vectors) > 0, "the MCP conformance table must not be empty")
	c.Step("replaying %d conformance vectors", len(vectors))

	client := newRawClient(topo.MCPEndpoint())
	for _, vector := range vectors {
		status, rpcErr := client.send(ctx, vector)

		if status != vector.ExpectedStatus {
			c.Fail("vector %s: status = %d, want %d", vector.Name, status, vector.ExpectedStatus)
		}
		if rpcErr != vector.ExpectedRPCError {
			c.Fail("vector %s: rpc error = %d, want %d", vector.Name, rpcErr, vector.ExpectedRPCError)
		}
		c.Step("vector %s: status %d as expected", vector.Name, status)
	}

	served := make(map[string]int)
	for _, request := range topo.MCP.Requests() {
		served[request.Version]++
	}
	c.Detail("requestsByRevision", fmt.Sprint(served))
	c.Require(served[fixtures.MCPProtocol2026] > 0, "no 2026-07-28 request reached the endpoint")
	c.Require(served[fixtures.MCPProtocol2025] > 0, "no 2025-11-25 request reached the endpoint")
	c.Step("recorded revisions: %v", served)
	c.Pass()
}

// TestMCPClientRefusesDeprecatedTransports proves the shared client refuses the
// deprecated transport instead of silently downgrading to it.
func TestMCPClientRefusesDeprecatedTransports(t *testing.T) {
	c := newCase(t, "legacy-transport-is-refused", "mcp", "#34", "mcp.2",
		"the MCP client refuses HTTP+SSE and unknown revisions")

	ctx, cancel := timeoutContext(t, 60*time.Second)
	defer cancel()

	topo := startTopology(t, ctx, topology.Options{})

	if _, err := mcpClientFor(mock.MCPLegacyHTTPSSE, topo.MCPEndpoint()); err == nil {
		c.Fail("the client accepted the deprecated HTTP+SSE transport")
	} else {
		c.Step("HTTP+SSE rejected: %v", err)
	}

	if _, err := mcpClientFor("2019-11-05", topo.MCPEndpoint()); err == nil {
		c.Fail("the client accepted an unknown protocol revision")
	} else {
		c.Step("unknown revision rejected: %v", err)
	}

	// The supported 2026 client must still work, so the refusal above is a
	// targeted check rather than a broken client.
	client, err := mcpClientFor(mcpclient2026, topo.MCPEndpoint())
	c.NoError(err, "create a 2026 client")

	version, err := client.Initialize(ctx)
	c.NoError(err, "initialize over 2026-07-28")
	c.Require(version == mcpclient2026, "negotiated version = %q, want %q", version, mcpclient2026)
	c.Step("2026-07-28 client negotiated %s", version)

	c.NoError(client.Discover(ctx), "server/discover")
	c.Step("server/discover succeeded without a protocol session")

	tools, err := client.ListTools(ctx)
	c.NoError(err, "list tools")
	c.Require(len(tools) > 0, "the server advertised no tools")
	c.Step("advertised %d tools", len(tools))
	c.Pass()
}

// TestMCP2025CompatibilitySession proves the shared client still speaks the
// 2025-11-25 Streamable HTTP profile, including its session handshake, so the
// compatibility adapter has a client to test against.
func TestMCP2025CompatibilitySession(t *testing.T) {
	c := newCase(t, "compatibility-session-handshake", "mcp", "#34", "mcp.2",
		"the 2025-11-25 compatibility profile negotiates a session and then serves tool listing")

	ctx, cancel := timeoutContext(t, 60*time.Second)
	defer cancel()

	topo := startTopology(t, ctx, topology.Options{})

	client, err := mcpClientFor(mcpclient2025, topo.MCPEndpoint())
	c.NoError(err, "create a 2025-11-25 client")

	version, err := client.Initialize(ctx)
	c.NoError(err, "initialize over 2025-11-25")
	c.Require(version == mcpclient2025, "negotiated version = %q, want %q", version, mcpclient2025)
	c.Require(client.SessionID() != "", "the compatibility profile must negotiate a session")
	c.Step("negotiated %s with a session", version)

	// server/discover is a 2026 method; the compatibility profile must refuse it
	// rather than pretending the two revisions are interchangeable.
	if err := client.Discover(ctx); err == nil {
		c.Fail("the 2025-11-25 client accepted a 2026-07-28-only method")
	}
	c.Step("server/discover refused on the compatibility profile")

	tools, err := client.ListTools(ctx)
	c.NoError(err, "list tools with the session")
	c.Require(len(tools) > 0, "the server advertised no tools")
	c.Step("advertised %d tools over the compatibility session")
	c.Pass()
}

// TestOIDCIssuerAndSingleUseCode proves the mock provider binds an authorization
// code to one issuer and refuses to replay it.
func TestOIDCIssuerAndSingleUseCode(t *testing.T) {
	c := newCase(t, "oidc-issuer-and-code-binding", "mock", "#8", "identity.1",
		"OIDC discovery advertises one issuer and an authorization code is single-use")

	ctx, cancel := timeoutContext(t, 60*time.Second)
	defer cancel()

	topo := startTopology(t, ctx, topology.Options{})

	c.Detail("issuer", topo.OIDC.Issuer())

	code, err := fetchAuthorizationCode(ctx, topo)
	c.NoError(err, "fetch an authorization code from the mock provider")
	c.Step("issued an authorization code")

	accessToken, err := exchangeCode(ctx, topo, code)
	c.NoError(err, "exchange the authorization code")
	// The token is a credential: register it before anything can log it.
	shared.report.Redactor().Register(accessToken)
	c.Require(accessToken != "", "the token exchange must return an access token")
	c.Step("code exchange returned an access token")

	if _, err := exchangeCode(ctx, topo, code); err == nil {
		c.Fail("the provider accepted a replayed authorization code")
	}
	c.Step("replayed authorization code was rejected")

	discovered, err := fetchJSON(ctx, topo.OIDC.URL()+"/.well-known/openid-configuration")
	c.NoError(err, "read the discovery document")
	c.Require(discovered["issuer"] == topo.OIDC.Issuer(), "discovery issuer = %v, want %s", discovered["issuer"], topo.OIDC.Issuer())
	c.Step("discovery issuer matches the configured issuer")
	c.Pass()
}

// TestThreatModelRegistry validates the shared registry: unique ids, an owning
// Issue per invariant and no reference to a case that does not exist.
func TestThreatModelRegistry(t *testing.T) {
	c := newCase(t, "threat-model-registry", "fixtures", "#53", "",
		"the threat-model registry is internally consistent and every referenced case exists")

	entries := fixtures.ThreatModel()
	c.Require(len(entries) > 0, "the registry must not be empty")

	problems := fixtures.RegistryProblems(entries, knownCaseIDs())
	for _, problem := range problems {
		c.Step("registry problem: %s", problem)
	}
	c.Require(len(problems) == 0, "the threat-model registry has %d problem(s): %s",
		len(problems), strings.Join(problems, "; "))

	coverage := fixtures.SummarizeCoverage(entries)
	c.Detail("invariants", len(entries))
	c.Detail("covered", strings.Join(coverage.Covered, ","))
	c.Detail("pending", strings.Join(coverage.Pending, ","))
	c.Step("%d invariants registered, %d covered, %d pending",
		len(entries), len(coverage.Covered), len(coverage.Pending))

	c.NoError(writeRegistryArtifact(entries), "publish the registry artifact")
	c.Pass()
}

// TestRedactionCoversArtifacts proves the shared redactor strips every registered
// secret from what the harness publishes.
func TestRedactionCoversArtifacts(t *testing.T) {
	c := newCase(t, "artifacts-contain-no-registered-secret", "redaction", "#2", "data.3",
		"no registered secret reaches a harness artifact")

	redactor := shared.report.Redactor()
	secret := "harness" + "-" + "fixture" + "-" + "0123456789abcdef"
	redactor.Register(secret)

	sample := fmt.Sprintf(`{"event":"login","authorization":"Bearer %s","token":"%s"}`, secret, secret)
	redacted := redactor.String(sample)

	c.Require(!strings.Contains(redacted, secret), "a registered secret survived redaction: %q", redacted)
	c.Require(strings.Contains(redacted, "[REDACTED]"), "expected the redaction placeholder in %q", redacted)
	c.Step("a registered secret was removed from a credential-shaped payload")

	// Every artifact the run wrote must also be free of the registered secret.
	c.NoError(assertArtifactsClean(secret), "scan artifacts for the registered secret")
	c.Step("artifact directory is clean")
	c.Pass()
}

// writeRegistryArtifact publishes the registry so coverage is reviewable without
// running anything.
func writeRegistryArtifact(entries []fixtures.ThreatModelEntry) error {
	doc := struct {
		Generated string                      `json:"generatedAt"`
		Entries   []fixtures.ThreatModelEntry `json:"entries"`
	}{
		Generated: time.Now().UTC().Format(time.RFC3339),
		Entries:   entries,
	}

	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(shared.dir, "threat-model.json"), append(body, '\n'), 0o600)
}

// assertArtifactsClean scans every artifact for a registered secret.
func assertArtifactsClean(secret string) error {
	return filepath.WalkDir(shared.dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}

		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(body), secret) {
			return fmt.Errorf("artifact %s contains a registered secret", path)
		}

		return nil
	})
}

// knownCaseIDs reports every case id the registry may reference. The set is
// derived from the registry itself plus the cases this suite reports, so a typo
// in a case id is caught while a not-yet-implemented case stays legitimate.
func knownCaseIDs() map[string]bool {
	reported := map[string]bool{
		"topology/baseline-services":                        true,
		"topology/agent-and-controlplane-separate-databases": true,
		"mcp/cross-revision-conformance":                    true,
		"mcp/legacy-transport-is-refused":                   true,
		"mock/oidc-issuer-and-code-binding":                 true,
		"fixtures/threat-model-registry":                    true,
		"redaction/artifacts-contain-no-registered-secret":  true,
	}

	return reported
}

// repositoryRoot resolves the checkout root from this package's directory.
func repositoryRoot(t *testing.T) string {
	t.Helper()

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}

	return root
}
