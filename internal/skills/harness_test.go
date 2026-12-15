package skills

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

var skillTestIDCounter atomic.Uint64

func skillTestID() string {
	value := skillTestIDCounter.Add(1)
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", value)
}

type skillTestClock struct {
	now time.Time
}

func (c skillTestClock) Now() domain.Timestamp { return c.now }

type skillTestDenials struct {
	store *sqlitestore.Store
	clock skillTestClock
}

func (d *skillTestDenials) RecordDenial(ctx context.Context, actor app.Actor, targets []domain.ResourceScope, reason string) error {
	now := d.clock.Now()
	event := domain.AuditEvent{
		ID: skillTestID(), OccurredAt: now, RecordedAt: now,
		Action: "authz.denied", Outcome: contract.AuditOutcomeDenied,
		Actor:  domain.AuditActor{Principal: actor.Principal, PrincipalKind: actor.Principal.Kind, OwningUserID: actor.OwningUserID},
		Target: targets, Transport: domain.TransportREST, Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile: contract.RedactionProfileStandard, RulesApplied: []contract.RedactionRule{},
			RedactedFields: []string{},
		},
		Detail: map[string]any{"reason": reason},
	}
	_, err := d.store.Audit().AppendAuditEvent(ctx, event)
	return err
}

type skillHarness struct {
	t           *testing.T
	ctx         context.Context
	store       *sqlitestore.Store
	service     *Service
	clock       skillTestClock
	installRoot string
	denials     *skillTestDenials
}

func newSkillHarness(t *testing.T, github GitHubConfig) *skillHarness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	clock := skillTestClock{now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	denials := &skillTestDenials{store: store, clock: clock}
	installRoot := filepath.Join(dir, "skills")
	service, err := New(Config{
		Store: store, AuditTx: audit, Denials: denials, Clock: clock, InstallRoot: installRoot,
		GitHub: github, NewID: func() (string, error) { return skillTestID(), nil },
	})
	if err != nil {
		t.Fatalf("build skill service: %v", err)
	}
	return &skillHarness{
		t: t, ctx: ctx, store: store, service: service, clock: clock,
		installRoot: installRoot, denials: denials,
	}
}

func skillOwnerActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "owner-user"},
		Role:        domain.RoleOwner,
		Permissions: domain.PermissionsForRole(domain.RoleOwner),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
}

func skillViewerActor() app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "viewer-user"},
		Role:        domain.RoleViewer,
		Permissions: domain.PermissionsForRole(domain.RoleViewer),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportREST,
	}
}

func skillTestDeclaration(version string) domain.SkillDeclaration {
	return domain.SkillDeclaration{
		Schema: domain.SkillSchemaV1, Name: "node-triage", Version: version,
		Description: "Read-only triage guidance for one node.", Entry: "SKILL.md",
		RequiredPermissions:  []domain.Permission{domain.PermissionNodesRead, domain.PermissionResourcesRead},
		RequiredCapabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindInventory},
		Parameters: []domain.SkillParameter{{
			Name: "node_id", Type: "string", Required: true, Description: "Node to triage.", MaxLength: 64,
		}},
		Context: &domain.SkillContextSpec{
			ResourceKinds: []domain.ResourceKind{contract.ResourceKindSystemdUnit}, NodeScoped: true,
		},
		Files: map[string]string{
			"SKILL.md": "# Node triage\n\nReview node {{node_id}} before planning a change.\n",
		},
	}
}

func skillBundle(t *testing.T, declaration domain.SkillDeclaration) []byte {
	t.Helper()
	data, err := EncodeBundle(declaration)
	if err != nil {
		t.Fatalf("encode bundle: %v", err)
	}
	return data
}

func skillBundleSource(data []byte) domain.SkillSource {
	return domain.SkillSource{Kind: domain.SkillSourceBundle, SHA256: SHA256Hex(data)}
}

func (h *skillHarness) installBundle(t *testing.T, actor app.Actor, declaration domain.SkillDeclaration, pinned bool) app.SkillInstallView {
	t.Helper()
	data := skillBundle(t, declaration)
	view, err := h.service.InstallSkill(h.ctx, actor, app.SkillInstallInput{
		Source: skillBundleSource(data), Bundle: data, ExpectedSHA256: SHA256Hex(data),
		Scope: domain.SkillInstallScopeGlobal, Pinned: pinned,
	})
	if err != nil {
		t.Fatalf("install skill: %v", err)
	}
	return view
}

func (h *skillHarness) updateBundle(t *testing.T, actor app.Actor, declaration domain.SkillDeclaration, pinned *bool) app.SkillUpdateResult {
	t.Helper()
	data := skillBundle(t, declaration)
	result, err := h.service.UpdateSkill(h.ctx, actor, app.SkillUpdateInput{
		Name: declaration.Name, Scope: domain.SkillInstallScopeGlobal,
		Source: skillBundleSource(data), Bundle: data, ExpectedSHA256: SHA256Hex(data), Pinned: pinned,
	})
	if err != nil {
		t.Fatalf("update skill: %v", err)
	}
	return result
}

func (h *skillHarness) seedNode(t *testing.T, name string) domain.NodeID {
	t.Helper()
	nodeID := skillTestID()
	node, err := domain.NewNode(nodeID, name, h.clock.Now())
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", h.clock.Now()); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := h.store.Nodes().CreateNode(h.ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	return nodeID
}

func (h *skillHarness) seedResource(t *testing.T, id string, kind domain.ResourceKind, nodeID domain.NodeID, displayName string) {
	t.Helper()
	stamp := h.clock.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(h.ctx,
		`INSERT INTO resources (id, kind, node_id, display_name, visibility, provenance_source,
			provenance_observed_at, provenance_confidence, updated_at)
		 VALUES (?, ?, ?, ?, 'active', 'admin', ?, 1, ?)`,
		id, string(kind), nodeID, displayName, stamp, stamp); err != nil {
		t.Fatalf("insert resource: %v", err)
	}
}

func (h *skillHarness) createRunningSkillTask(t *testing.T, name string) domain.TaskID {
	t.Helper()
	taskID := skillTestID()
	task, err := domain.NewTask(taskID, "skill.review", contract.RiskLevelLow,
		skillOwnerActor().Principal, h.clock.Now())
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	task.Targets = []domain.ResourceScope{domain.SkillResourceScope(name)}
	deadline := h.clock.Now().Add(time.Hour)
	task.ExpiresAt = &deadline
	for _, trigger := range []string{"approval_not_required", "agent_claimed", "execution_started"} {
		if err := task.ApplyTrigger(trigger, h.clock.Now()); err != nil {
			t.Fatalf("advance task with %s: %v", trigger, err)
		}
	}
	if err := h.store.Tasks().CreateTask(h.ctx, *task); err != nil {
		t.Fatalf("create running task: %v", err)
	}
	return taskID
}

func (h *skillHarness) auditEvents(t *testing.T) []domain.AuditEvent {
	t.Helper()
	page, err := h.store.Audit().ListAuditEvents(h.ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 500})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	return page.Items
}

func skillEventByAction(events []domain.AuditEvent, action string) []domain.AuditEvent {
	matches := make([]domain.AuditEvent, 0, 1)
	for _, event := range events {
		if event.Action == action {
			matches = append(matches, event)
		}
	}
	return matches
}

func skillBaseDirectory(h *skillHarness, name string) string {
	return filepath.Join(h.installRoot, "global", name)
}

func skillVersionDirectory(h *skillHarness, name, version, digest string) string {
	return filepath.Join(skillBaseDirectory(h, name), "versions", versionDirectoryName(version, digest))
}

func newSkillGitHubServer(t *testing.T, handlerStatus int, body []byte, requests *atomic.Int64) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(newSkillGitHubHandler(t, handlerStatus, body, requests))
	t.Cleanup(server.Close)
	return server
}

func newSkillGitHubHandler(t *testing.T, status int, body []byte, requests *atomic.Int64) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests != nil {
			requests.Add(1)
		}
		expected := "/owner/repo/" + strings.Repeat("a", 40) + "/skills/node-triage/skill.json"
		if r.URL.Path != expected {
			t.Errorf("GitHub source path = %q, want %q", r.URL.Path, expected)
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

func skillGitHubTrusted(baseURL string) GitHubConfig {
	return GitHubConfig{
		BaseURL: baseURL, AllowLoopbackHTTP: true,
		Trusted: []GitHubTrustedSource{{Repository: "owner/repo", Ref: strings.Repeat("a", 40)}},
	}
}

func skillGitHubSource() domain.SkillSource {
	return domain.SkillSource{
		Kind: domain.SkillSourceGitHub, Repository: "owner/repo",
		Ref: strings.Repeat("a", 40), Path: "skills/node-triage/skill.json",
	}
}
