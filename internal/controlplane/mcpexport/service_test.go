package mcpexport

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/evidencepkg"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// This file owns the MCP export service tests. The storage, snapshot and redaction services are
// replaced by narrow in-memory fakes so the tests exercise the exported rules: preauthorization,
// frozen scope, asynchronous progress, cancellation, delivery and the stable failure reasons.

// fixedClock is one deterministic instant source.
type fixedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fixedClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fixedClock) advance(duration time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(duration)
	c.mu.Unlock()
}

// testHarness bundles the service and its fakes.
type testHarness struct {
	service  *Service
	clock    *fixedClock
	tasks    *fakeTasks
	agents   *fakeAgents
	users    *fakeUsers
	nodes    *fakeNodes
	groups   *fakeGroups
	grants   *fakeGrantRepo
	audit    *fakeAuditService
	denials  *fakeDenials
	packager *fakePackager
	now      time.Time
	idMu     sync.Mutex
	nextID   int
}

// newTestHarness builds a service with one active Agent on node n1.
func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	h := &testHarness{
		clock:    &fixedClock{now: now},
		tasks:    newFakeTasks(t, now, "task-1", "n1"),
		agents:   newFakeAgents(t, now, "agent-1", "user-owner", "n1"),
		users:    newFakeUsers("user-owner"),
		nodes:    newFakeNodes("n1", "n2"),
		groups:   &fakeGroups{},
		grants:   &fakeGrantRepo{items: map[string]domain.ExportPreauthorization{}},
		audit:    &fakeAuditService{},
		denials:  &fakeDenials{},
		packager: &fakePackager{},
		now:      now,
	}
	service, err := New(Config{
		Tasks:      h.tasks,
		Audit:      &fakeAuditReader{},
		Agents:     h.agents,
		Users:      h.users,
		Nodes:      h.nodes,
		NodeGroups: h.groups,
		Grants:     h.grants,
		Snapshots:  &stubSnapshots{},
		Redaction:  &stubRedaction{},
		Auditor:    h.audit,
		Denials:    h.denials,
		Clock:      h.clock,
		NewID:      h.newID,
		WorkDir:    t.TempDir(),
		Packager:   h.packager,
		ResolveActor: func(_ context.Context, actor app.Actor) (app.Actor, error) {
			if actor.Principal.IsAgent() {
				agent, err := h.agents.GetAgentIdentity(context.Background(),
					domain.AgentIdentityID(actor.Principal.ID))
				if err != nil {
					return app.Actor{}, err
				}
				owner := agent.OwningUserID
				actor.OwningUserID = &owner
				actor.Scopes = append([]domain.ResourceScope(nil), agent.EffectiveScope...)
			}
			return actor, nil
		},
	})
	if err != nil {
		t.Fatalf("build export service: %v", err)
	}
	h.service = service
	return h
}

// newID returns a deterministic 36-character UUID-shaped identifier.
func (h *testHarness) newID() (string, error) {
	h.idMu.Lock()
	defer h.idMu.Unlock()
	h.nextID++
	return fmt.Sprintf("%08d-0000-4000-8000-%012d", h.nextID, h.nextID), nil
}

// ownerActor is an Owner with instance scope.
func (h *testHarness) ownerActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		Role:        domain.RoleOwner,
		Permissions: []domain.Permission{domain.PermissionEvidenceExport},
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportMCP,
	}
}

// agentActor is the active Agent on n1.
func (h *testHarness) agentActor() app.Actor {
	owner := domain.UserID("user-owner")
	return app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID:   &owner,
		Permissions:    []domain.Permission{domain.PermissionEvidenceExport},
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		GrantsResolved: true,
		Transport:      domain.TransportMCP,
	}
}

// grantAgent issues a grant covering n1.
func (h *testHarness) grantAgent(t *testing.T) domain.ExportPreauthorization {
	t.Helper()
	grant, err := h.service.CreatePreauthorization(context.Background(), h.ownerActor(),
		app.ExportPreauthorizationInput{
			AgentID:      "agent-1",
			Scope:        []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
			Categories:   []domain.EvidenceKind{domain.EvidenceKindLogFragment},
			ValidityDays: 90,
		})
	if err != nil {
		t.Fatalf("create preauthorization: %v", err)
	}
	return grant
}

// TestStartExportRequiresAnActivePreauthorization proves an Agent cannot export on RBAC alone.
func TestStartExportRequiresAnActivePreauthorization(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason != app.ExportReasonPreauthorizationRequired {
		t.Fatalf("reason = %q (%v), want %q", reason, err, app.ExportReasonPreauthorizationRequired)
	}
	if len(h.denials.reasons) == 0 || h.denials.reasons[0] != string(app.ExportReasonPreauthorizationRequired) {
		t.Fatalf("denial reasons = %v", h.denials.reasons)
	}
}

// TestStartExportRejectsAESBeforeCreatingAJob pins the "AES never travels through MCP" rule.
func TestStartExportRejectsAESBeforeCreatingAJob(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	h.grantAgent(t)
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatAES256Zip,
	})
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason != app.ExportReasonFormatNotSupported {
		t.Fatalf("reason = %q (%v), want format_not_supported", reason, err)
	}
	if len(h.service.jobs) != 0 {
		t.Fatalf("an AES refusal created %d job(s)", len(h.service.jobs))
	}
}

// TestStartExportRejectsTaskOutsideTheGrant proves the scope check is all-or-nothing.
func TestStartExportRejectsTaskOutsideTheGrant(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	h.grantAgent(t)
	h.tasks.tasks["task-2"] = testTask(t, h.now, "task-2", "n2")
	_, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-2",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason != app.ExportReasonScopeNotCovered {
		t.Fatalf("reason = %q (%v), want scope_not_covered", reason, err)
	}
}

// TestExportRunsAsynchronouslyAndDeliversStrictZip proves start returns before packaging, progress
// is observable, the job is strict, and the complete-file digest and sidecar are delivered.
func TestExportRunsAsynchronouslyAndDeliversStrictZip(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	grant := h.grantAgent(t)
	h.packager.block = true
	h.packager.started = make(chan struct{})
	h.packager.release = make(chan struct{})
	h.packager.result = app.ExportArtifact{
		Data:             []byte("synthetic strict zip bytes"),
		ArchiveName:      "export.zip",
		RedactionProfile: contract.RedactionProfileStrict,
	}
	startedAt := time.Now()
	result, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	if err != nil {
		t.Fatalf("StartExport: %v", err)
	}
	if result.Replayed {
		t.Fatal("the first start must not be a replay")
	}
	if time.Since(startedAt) > time.Second {
		t.Fatal("start blocked on packaging")
	}
	if result.Value.Status == contract.ExportStatusReady {
		t.Fatalf("start completed the package synchronously")
	}
	if result.Value.Format != contract.ExportFormatStrictRedactedZip {
		t.Fatalf("initial format = %q, want strict_redacted_zip", result.Value.Format)
	}
	<-h.packager.started
	close(h.packager.release)

	job := h.waitForStatus(t, result.Value.ID, contract.ExportStatusReady)
	if job.Format != contract.ExportFormatStrictRedactedZip {
		t.Fatalf("format = %q, want strict_redacted_zip", job.Format)
	}
	if job.SHA256 != digestHex([]byte("synthetic strict zip bytes")) {
		t.Fatalf("sha256 = %q", job.SHA256)
	}
	if job.SizeBytes != int64(len("synthetic strict zip bytes")) {
		t.Fatalf("size = %d", job.SizeBytes)
	}
	expectedSidecar := evidencepkg.SidecarText("export.zip", digestHex([]byte("synthetic strict zip bytes")))
	if string(job.Sidecar) != string(expectedSidecar) {
		t.Fatalf("sidecar = %q, want %q", job.Sidecar, expectedSidecar)
	}
	if job.Delivery != string(app.ExportDeliveryResource) {
		t.Fatalf("delivery = %q, want mcp_resource", job.Delivery)
	}
	if job.GrantID != grant.ID {
		t.Fatalf("grant id = %q, want %q", job.GrantID, grant.ID)
	}

	artifact, err := h.service.OpenExport(context.Background(), h.agentActor(), result.Value.ID)
	if err != nil {
		t.Fatalf("OpenExport: %v", err)
	}
	if string(artifact.Data) != "synthetic strict zip bytes" {
		t.Fatalf("artifact data = %q", artifact.Data)
	}
	if artifact.SHA256 != job.SHA256 || string(artifact.Sidecar) != string(expectedSidecar) {
		t.Fatalf("artifact digest/sidecar = %q/%q", artifact.SHA256, artifact.Sidecar)
	}
	if artifact.RedactionProfile != contract.RedactionProfileStrict {
		t.Fatalf("redaction profile = %q", artifact.RedactionProfile)
	}

	updated, err := h.service.GetExport(context.Background(), h.agentActor(), result.Value.ID)
	if err != nil {
		t.Fatalf("GetExport after download: %v", err)
	}
	if updated.DownloadCount != 1 {
		t.Fatalf("download count = %d, want 1", updated.DownloadCount)
	}
	if !h.audit.waitForAction(domain.AuditActionEvidenceExportCompleted, time.Second) ||
		!h.audit.waitForAction(domain.AuditActionEvidenceExportDownloaded, time.Second) {
		t.Fatalf("audit actions = %v", h.audit.actions())
	}
}

// TestCancelExportStopsAtCheckpoint proves cancellation is cooperative and produces no package.
func TestCancelExportStopsAtCheckpoint(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	h.grantAgent(t)
	h.packager.block = true
	h.packager.started = make(chan struct{})
	h.packager.release = make(chan struct{})
	h.packager.waitForCancel = true
	start, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	if err != nil {
		t.Fatalf("StartExport: %v", err)
	}
	<-h.packager.started
	job, err := h.service.CancelExport(context.Background(), h.agentActor(), start.Value.ID, "operator stop")
	if err != nil {
		t.Fatalf("CancelExport: %v", err)
	}
	if job.Status != contract.ExportStatusCancelled {
		t.Fatalf("status = %q, want cancelled", job.Status)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := h.service.OpenExport(context.Background(), h.agentActor(), start.Value.ID); err == nil {
		t.Fatal("a cancelled export must not deliver a package")
	}
}

// TestRevocationBlocksDownloadButKeepsProgressRead proves revocation is immediate for downloads
// while the creator can still observe the settled metadata.
func TestRevocationBlocksDownloadButKeepsProgressRead(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	grant := h.grantAgent(t)
	h.packager.result = app.ExportArtifact{
		Data:             []byte("package"),
		Sidecar:          []byte("sidecar"),
		ArchiveName:      "export.zip",
		RedactionProfile: contract.RedactionProfileStrict,
	}
	start, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	if err != nil {
		t.Fatalf("StartExport: %v", err)
	}
	h.waitForStatus(t, start.Value.ID, contract.ExportStatusReady)
	if _, err := h.service.RevokePreauthorization(context.Background(), h.ownerActor(), grant.ID,
		"incident closed"); err != nil {
		t.Fatalf("RevokePreauthorization: %v", err)
	}
	if _, err := h.service.GetExport(context.Background(), h.agentActor(), start.Value.ID); err != nil {
		t.Fatalf("progress read after revocation: %v", err)
	}
	_, err = h.service.OpenExport(context.Background(), h.agentActor(), start.Value.ID)
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason != app.ExportReasonPreauthorizationRevoked {
		t.Fatalf("download reason = %q (%v), want preauthorization_revoked", reason, err)
	}
}

// TestDownloadRequiresEveryResourcePermission proves a narrowed Agent scope blocks the whole
// package rather than delivering the part it still covers.
func TestDownloadRequiresEveryResourcePermission(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	h.tasks.tasks["task-2"] = testTask(t, h.now, "task-2", "n1", "n2")
	agent := h.agents.agents["agent-1"]
	agent.EffectiveScope = []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: "n1"},
		{Type: contract.ScopeTypeNode, ID: "n2"},
	}
	h.agents.agents["agent-1"] = agent
	if _, err := h.service.CreatePreauthorization(context.Background(), h.ownerActor(),
		app.ExportPreauthorizationInput{
			AgentID: "agent-1",
			Scope: []domain.ResourceScope{
				{Type: contract.ScopeTypeNode, ID: "n1"},
				{Type: contract.ScopeTypeNode, ID: "n2"},
			},
			ValidityDays: 90,
		}); err != nil {
		t.Fatalf("create preauthorization: %v", err)
	}
	h.packager.result = app.ExportArtifact{
		Data:             []byte("package"),
		Sidecar:          []byte("sidecar"),
		ArchiveName:      "export.zip",
		RedactionProfile: contract.RedactionProfileStrict,
	}
	start, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-2",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	if err != nil {
		t.Fatalf("StartExport: %v", err)
	}
	h.waitForStatus(t, start.Value.ID, contract.ExportStatusReady)

	agent.EffectiveScope = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}}
	h.agents.agents["agent-1"] = agent
	_, err = h.service.OpenExport(context.Background(), h.agentActor(), start.Value.ID)
	reason, ok := app.ExportFailureReasonOf(err)
	if !ok || reason != app.ExportReasonScopeNotCovered {
		t.Fatalf("download reason = %q (%v), want scope_not_covered", reason, err)
	}
}

// TestPackagerFailureIsStableAndAudited proves a redaction refusal reaches the caller unchanged.
func TestPackagerFailureIsStableAndAudited(t *testing.T) {
	t.Parallel()

	h := newTestHarness(t)
	h.grantAgent(t)
	h.packager.err = app.NewExportFailure(app.ExportReasonNoDeliverableEntries,
		errors.New("nothing to deliver"))
	start, err := h.service.StartExport(context.Background(), h.agentActor(), app.ExportStartInput{
		TaskID: "task-1",
		Format: contract.ExportFormatStrictRedactedZip,
	})
	if err != nil {
		t.Fatalf("StartExport: %v", err)
	}
	job := h.waitForStatus(t, start.Value.ID, contract.ExportStatusFailed)
	if job.FailureReason != app.ExportReasonNoDeliverableEntries {
		t.Fatalf("failure reason = %q", job.FailureReason)
	}
	if !h.audit.waitForAction(domain.AuditActionEvidenceExportFailed, time.Second) {
		t.Fatalf("audit actions = %v", h.audit.actions())
	}
}

// waitForStatus polls the service until the job reaches the expected status.
func (h *testHarness) waitForStatus(t *testing.T, id domain.ExportID,
	status domain.ExportStatus) app.ExportJob {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		job, err := h.service.GetExport(context.Background(), h.agentActor(), id)
		if err != nil {
			t.Fatalf("GetExport(%s): %v", id, err)
		}
		if job.Status == status {
			return job
		}
		time.Sleep(5 * time.Millisecond)
	}
	job, _ := h.service.GetExport(context.Background(), h.agentActor(), id)
	t.Fatalf("export %s did not reach %q; last status %q (%s)", id, status, job.Status, job.FailureReason)
	return app.ExportJob{}
}

// testTask builds one evidence task with node targets.
func testTask(t *testing.T, now time.Time, id string, nodes ...string) domain.Task {
	t.Helper()
	createdBy, err := domain.NewPrincipal(contract.PrincipalKindUser, "user-owner")
	if err != nil {
		t.Fatalf("principal: %v", err)
	}
	task, err := domain.NewTask(domain.TaskID(id), "evidence.export", contract.RiskLevelLow, createdBy, now)
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	for _, node := range nodes {
		task.Targets = append(task.Targets, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: node})
	}
	return *task
}

// fakeTasks is a read-only task source.
type fakeTasks struct {
	mu    sync.Mutex
	tasks map[domain.TaskID]domain.Task
}

func newFakeTasks(t *testing.T, now time.Time, id, node string) *fakeTasks {
	t.Helper()
	task := testTask(t, now, id, node)
	return &fakeTasks{tasks: map[domain.TaskID]domain.Task{domain.TaskID(id): task}}
}

func (f *fakeTasks) GetTask(_ context.Context, id domain.TaskID) (domain.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	task, ok := f.tasks[id]
	if !ok {
		return domain.Task{}, persistence.ErrNotFound
	}
	return task, nil
}

// fakeAgents is a read-only Agent source.
type fakeAgents struct {
	agents map[domain.AgentIdentityID]domain.AgentIdentity
}

func newFakeAgents(t *testing.T, now time.Time, id, owner, node string) *fakeAgents {
	t.Helper()
	agent, err := domain.HydrateAgentIdentity(domain.AgentIdentityID(id),
		contract.AgentIdentityStatusActive, domain.NodeID(node), "fingerprint",
		contract.AgentKeyAlgorithmMLDsaX65)
	if err != nil {
		t.Fatalf("agent: %v", err)
	}
	agent.OwningUserID = domain.UserID(owner)
	agent.EffectiveScope = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node}}
	agent.CreatedAt = now
	return &fakeAgents{agents: map[domain.AgentIdentityID]domain.AgentIdentity{
		domain.AgentIdentityID(id): *agent,
	}}
}

func (f *fakeAgents) GetAgentIdentity(_ context.Context,
	id domain.AgentIdentityID) (domain.AgentIdentity, error) {
	agent, ok := f.agents[id]
	if !ok {
		return domain.AgentIdentity{}, persistence.ErrNotFound
	}
	return agent, nil
}

// fakeUsers is a read-only account source.
type fakeUsers struct {
	users map[domain.UserID]persistence.UserAccount
}

func newFakeUsers(ids ...domain.UserID) *fakeUsers {
	users := make(map[domain.UserID]persistence.UserAccount, len(ids))
	for _, id := range ids {
		users[id] = persistence.UserAccount{ID: id, Username: string(id), Status: persistence.UserStatusActive}
	}
	return &fakeUsers{users: users}
}

func (f *fakeUsers) GetUser(_ context.Context, id domain.UserID) (persistence.UserAccount, error) {
	user, ok := f.users[id]
	if !ok {
		return persistence.UserAccount{}, persistence.ErrNotFound
	}
	return user, nil
}

// fakeNodes is a read-only node source.
type fakeNodes struct {
	nodes map[domain.NodeID]domain.Node
}

func newFakeNodes(ids ...domain.NodeID) *fakeNodes {
	nodes := make(map[domain.NodeID]domain.Node, len(ids))
	for _, id := range ids {
		node, _ := domain.HydrateNode(id, contract.NodeStatusActive, string(id))
		nodes[id] = *node
	}
	return &fakeNodes{nodes: nodes}
}

func (f *fakeNodes) GetNode(_ context.Context, id domain.NodeID) (domain.Node, error) {
	node, ok := f.nodes[id]
	if !ok {
		return domain.Node{}, persistence.ErrNotFound
	}
	return node, nil
}

// fakeGroups expands no nested groups in these tests.
type fakeGroups struct{}

func (fakeGroups) ListDescendantGroupIDs(_ context.Context,
	id domain.NodeGroupID) ([]domain.NodeGroupID, error) {
	return []domain.NodeGroupID{id}, nil
}

// fakeGrantRepo is an in-memory preauthorization repository with the same one-way revocation rule.
type fakeGrantRepo struct {
	mu    sync.Mutex
	items map[string]domain.ExportPreauthorization
}

func (f *fakeGrantRepo) CreatePreauthorization(_ context.Context,
	grant domain.ExportPreauthorization) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.items[grant.ID]; exists {
		return persistence.ErrConflict
	}
	f.items[grant.ID] = grant
	return nil
}

func (f *fakeGrantRepo) GetPreauthorization(_ context.Context,
	id string) (domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	grant, ok := f.items[id]
	if !ok {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	return grant, nil
}

func (f *fakeGrantRepo) GetActivePreauthorization(_ context.Context, kind domain.PrincipalKind,
	id string, now domain.Timestamp) (domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var newest domain.ExportPreauthorization
	found := false
	for _, grant := range f.items {
		if grant.GranteeKind != kind || grant.GranteeID != id || !grant.ActiveAt(now) {
			continue
		}
		if !found || grant.CreatedAt.After(newest.CreatedAt) {
			newest = grant
			found = true
		}
	}
	if !found {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	return newest, nil
}

func (f *fakeGrantRepo) ListPreauthorizations(_ context.Context,
	filter persistence.ExportAuthorizationFilter,
	page persistence.Page) (persistence.ExportAuthorizationPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]domain.ExportPreauthorization, 0, len(f.items))
	for _, grant := range f.items {
		if filter.GranteeID != "" && grant.GranteeID != filter.GranteeID {
			continue
		}
		if filter.GranteeKind != nil && grant.GranteeKind != *filter.GranteeKind {
			continue
		}
		if filter.Status != nil && grant.StatusAt(filter.Now) != *filter.Status {
			continue
		}
		items = append(items, grant)
	}
	if page.Limit > 0 && len(items) > page.Limit {
		items = items[:page.Limit]
	}
	return persistence.ExportAuthorizationPage{Items: items}, nil
}

func (f *fakeGrantRepo) RevokePreauthorization(_ context.Context, id string,
	revokedAt domain.Timestamp, revokedBy domain.Principal,
	reason string) (domain.ExportPreauthorization, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	grant, ok := f.items[id]
	if !ok {
		return domain.ExportPreauthorization{}, persistence.ErrNotFound
	}
	if err := grant.Revoke(revokedBy, reason, revokedAt); err != nil {
		if grant.RevokedAt != nil {
			return domain.ExportPreauthorization{}, persistence.ErrConflict
		}
		return domain.ExportPreauthorization{}, persistence.ErrInvalidRecord
	}
	f.items[id] = grant
	return grant, nil
}

// fakeAuditReader returns no audit events; the packager tests do not use it.
type fakeAuditReader struct{}

func (fakeAuditReader) GetAuditEvent(_ context.Context, _ int64) (domain.AuditEvent, error) {
	return domain.AuditEvent{}, persistence.ErrNotFound
}

// fakeAuditService captures the events the service appends.
type fakeAuditService struct {
	mu     sync.Mutex
	events []domain.AuditEvent
}

func (f *fakeAuditService) Record(_ context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	event.Sequence = int64(len(f.events) + 1)
	f.events = append(f.events, event)
	return event, nil
}

func (f *fakeAuditService) ListAuditEvents(_ context.Context, _ app.Actor, _ app.AuditFilter,
	_ app.PageRequest) (app.ListResult[domain.AuditEvent], error) {
	return app.ListResult[domain.AuditEvent]{}, nil
}

func (f *fakeAuditService) waitForAction(action string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if f.hasAction(action) {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return f.hasAction(action)
}

func (f *fakeAuditService) hasAction(action string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, event := range f.events {
		if event.Action == action {
			return true
		}
	}
	return false
}

func (f *fakeAuditService) actions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.events))
	for _, event := range f.events {
		out = append(out, event.Action)
	}
	return out
}

// fakeDenials captures authz.denied reasons.
type fakeDenials struct {
	reasons []string
}

func (f *fakeDenials) RecordDenial(_ context.Context, _ app.Actor, _ []domain.ResourceScope,
	reason string) error {
	f.reasons = append(f.reasons, reason)
	return nil
}

// fakePackager returns a synthetic package and can block for cancellation tests.
type fakePackager struct {
	mu            sync.Mutex
	block         bool
	waitForCancel bool
	started       chan struct{}
	release       chan struct{}
	result        app.ExportArtifact
	err           error
	once          sync.Once
}

func (f *fakePackager) Build(ctx context.Context, spec BuildSpec,
	progress ProgressFunc) (app.ExportArtifact, error) {
	if f.started != nil {
		f.once.Do(func() { close(f.started) })
	}
	if progress != nil {
		if err := progress(30, "redacting"); err != nil {
			return app.ExportArtifact{}, err
		}
	}
	if f.block {
		if f.waitForCancel {
			<-ctx.Done()
			return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonCancelled, ctx.Err())
		}
		<-f.release
	}
	f.mu.Lock()
	err := f.err
	artifact := f.result
	f.mu.Unlock()
	if err != nil {
		return app.ExportArtifact{}, err
	}
	if artifact.Data == nil {
		artifact.Data = []byte("package")
	}
	if artifact.SHA256 == "" {
		artifact.SHA256 = digestHex(artifact.Data)
	}
	if artifact.SizeBytes == 0 {
		artifact.SizeBytes = int64(len(artifact.Data))
	}
	if artifact.ArchiveName == "" {
		artifact.ArchiveName = string(spec.JobID) + ".zip"
	}
	if artifact.Sidecar == nil {
		artifact.Sidecar = evidencepkg.SidecarText(artifact.ArchiveName, artifact.SHA256)
	}
	if artifact.RedactionProfile == "" {
		artifact.RedactionProfile = contract.RedactionProfileStrict
	}
	artifact.ExportID = spec.JobID
	return artifact, nil
}

// stubSnapshots satisfies the port without being used by a fake packager.
type stubSnapshots struct{}

func (stubSnapshots) Collect(context.Context, app.Actor, app.EvidenceCollectRequest) (domain.EvidenceSnapshot, error) {
	return domain.EvidenceSnapshot{}, errors.New("not used")
}
func (stubSnapshots) Get(context.Context, app.Actor, domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	return domain.EvidenceSnapshot{}, errors.New("not used")
}
func (stubSnapshots) List(context.Context, app.Actor, app.EvidenceSnapshotFilter,
	app.PageRequest) (app.ListResult[domain.EvidenceSnapshot], error) {
	return app.ListResult[domain.EvidenceSnapshot]{}, errors.New("not used")
}
func (stubSnapshots) Verify(context.Context, app.Actor, domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error) {
	return domain.EvidenceSnapshot{}, errors.New("not used")
}

// stubRedaction satisfies the port without being used by a fake packager.
type stubRedaction struct{}

func (stubRedaction) PrepareRedaction(context.Context, app.Actor,
	app.EvidenceRedactionRequest) (app.EvidenceRedactionResult, error) {
	return app.EvidenceRedactionResult{}, errors.New("not used")
}
func (stubRedaction) GetRedactionRun(context.Context, app.Actor, string) (domain.EvidenceRedactionRun, error) {
	return domain.EvidenceRedactionRun{}, errors.New("not used")
}
func (stubRedaction) PreviewRedaction(context.Context, app.Actor, string) (domain.RedactionPreview, error) {
	return domain.RedactionPreview{}, errors.New("not used")
}
func (stubRedaction) ListQuarantine(context.Context, app.Actor, app.QuarantineFilter,
	app.PageRequest) (app.ListResult[domain.QuarantineEntry], error) {
	return app.ListResult[domain.QuarantineEntry]{}, errors.New("not used")
}
func (stubRedaction) ReleaseQuarantine(context.Context, app.Actor,
	app.QuarantineReleaseRequest) (domain.QuarantineRelease, error) {
	return domain.QuarantineRelease{}, errors.New("not used")
}
