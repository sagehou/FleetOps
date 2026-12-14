package composeconfig_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	agentcompose "github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	controlcompose "github.com/sagehou/FleetOps/internal/operations/composeconfig"
	"github.com/sagehou/FleetOps/internal/persistence"
)

var serviceNow = time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)

var testNode = domain.NodeID("22222222-2222-4222-8222-222222222222")
var otherNode = domain.NodeID("33333333-3333-4333-8333-333333333333")

type fakeRepository struct {
	snapshots  map[string]agentcompose.Snapshot
	plans      map[string]agentcompose.RestorePlan
	lastFilter persistence.ComposeConfigFilter
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{
		snapshots: make(map[string]agentcompose.Snapshot),
		plans:     make(map[string]agentcompose.RestorePlan),
	}
}

func (f *fakeRepository) seed(snapshot agentcompose.Snapshot) {
	f.snapshots[string(snapshot.NodeID)+"\x00"+snapshot.Project+"\x00"+snapshot.Digest] = snapshot
}

func (f *fakeRepository) GetComposeSnapshot(_ context.Context, nodeID domain.NodeID,
	project, digest string) (agentcompose.Snapshot, error) {
	snapshot, found := f.snapshots[string(nodeID)+"\x00"+project+"\x00"+digest]
	if !found {
		return agentcompose.Snapshot{}, persistence.ErrNotFound
	}
	return snapshot, nil
}

func (f *fakeRepository) ListComposeSnapshots(_ context.Context,
	filter persistence.ComposeConfigFilter) ([]agentcompose.SnapshotMeta, error) {
	f.lastFilter = filter
	var metas []agentcompose.SnapshotMeta
	for _, snapshot := range f.snapshots {
		if filter.NodeID != "" && snapshot.NodeID != filter.NodeID {
			continue
		}
		if filter.Project != "" && snapshot.Project != filter.Project {
			continue
		}
		metas = append(metas, snapshot.Meta())
	}
	return metas, nil
}

func (f *fakeRepository) SaveComposeRestorePlan(_ context.Context, plan agentcompose.RestorePlan) error {
	f.plans[plan.PlanID] = plan
	return nil
}

func (f *fakeRepository) GetComposeRestorePlan(_ context.Context, planID string) (agentcompose.RestorePlan, error) {
	plan, found := f.plans[planID]
	if !found {
		return agentcompose.RestorePlan{}, persistence.ErrNotFound
	}
	return plan, nil
}

type fakeAudit struct {
	events []domain.AuditEvent
}

func (f *fakeAudit) Record(_ context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	f.events = append(f.events, event)
	return event, nil
}

func (f *fakeAudit) find(action string) (domain.AuditEvent, bool) {
	for _, event := range f.events {
		if event.Action == action {
			return event, true
		}
	}
	return domain.AuditEvent{}, false
}

type fakeDenials struct {
	actions []string
	reasons []string
}

func (f *fakeDenials) RecordDenial(_ context.Context, _ app.Actor, _ []domain.ResourceScope, reason string) error {
	f.actions = append(f.actions, domain.AuditActionAuthorizationDenied)
	f.reasons = append(f.reasons, reason)
	return nil
}

func buildSnapshot(t *testing.T, nodeID domain.NodeID, project, image string, complete bool) agentcompose.Snapshot {
	t.Helper()
	content := []byte("services:\n  web:\n    image: " + image + "\n")
	sum := sha256.Sum256(content)
	service := agentcompose.Service{
		Name:       "web",
		Image:      image,
		WorkingDir: "/srv/app",
		Declared:   []string{"image"},
	}
	fingerprint, err := agentcompose.ServiceFingerprint(project, service)
	if err != nil {
		t.Fatalf("service fingerprint: %v", err)
	}
	service.Fingerprint = fingerprint
	snapshot := agentcompose.Snapshot{
		Version:    agentcompose.SnapshotVersion,
		NodeID:     nodeID,
		Project:    project,
		WorkingDir: "/srv/app",
		CapturedAt: serviceNow,
		Complete:   complete,
		Services:   []agentcompose.Service{service},
		Files: []agentcompose.SourceFile{{
			Path:            "compose.yaml",
			SHA256:          "sha256:" + hex.EncodeToString(sum[:]),
			Size:            int64(len(content)),
			ContentRetained: true,
		}},
		Containers: []string{"shop-web-1"},
	}
	snapshot.Digest, err = agentcompose.ComputeDigest(snapshot)
	if err != nil {
		t.Fatalf("snapshot digest: %v", err)
	}
	return snapshot
}

func ownerActor(nodeID domain.NodeID, withStepUp bool) app.Actor {
	actor := app.Actor{
		Principal: domain.Principal{
			Kind: contract.PrincipalKindUser, ID: domain.UserID("21111111-1111-4111-8111-111111111111"),
			DisplayName: "owner",
		},
		Permissions: []domain.Permission{
			domain.PermissionResourcesRead, domain.PermissionPlansCreate, domain.PermissionPlansApprove,
		},
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: string(nodeID)}},
		Transport: domain.TransportREST,
	}
	if withStepUp {
		actor.StepUpMethod = contract.StepUpMethodTOTP
		actor.StepUpAt = serviceNow
	}
	return actor
}

func newService(t *testing.T, repo persistence.ComposeConfigRepository,
	audit *fakeAudit, denials *fakeDenials) *controlcompose.Service {
	t.Helper()
	service, err := controlcompose.New(controlcompose.Config{
		Store: repo, Audit: audit, Denials: denials,
		Clock: clockFunc(func() time.Time { return serviceNow }),
		NewID: func() (string, error) { return "audit-event", nil },
	})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	return service
}

type clockFunc func() time.Time

func (f clockFunc) Now() domain.Timestamp { return f() }

func TestComposeServiceReadsUnderTheCallersScope(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	repo.seed(snapshot)
	audit := &fakeAudit{}
	service := newService(t, repo, audit, &fakeDenials{})
	actor := ownerActor(testNode, false)
	got, err := service.GetSnapshot(context.Background(), actor, testNode, "shop", snapshot.Digest)
	if err != nil {
		t.Fatalf("get snapshot: %v", err)
	}
	if got.Digest != snapshot.Digest || got.Project != "shop" {
		t.Fatalf("read snapshot = %+v", got.Meta())
	}
	metas, err := service.ListSnapshots(context.Background(), actor,
		controlcompose.SnapshotFilter{NodeID: testNode, Project: "shop"}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(metas.Items) != 1 || !repo.lastFilter.Scoped || repo.lastFilter.Unrestricted ||
		len(repo.lastFilter.AllowedNodeIDs) != 1 || repo.lastFilter.AllowedNodeIDs[0] != testNode {
		t.Fatalf("list filter = %+v items = %+v", repo.lastFilter, metas.Items)
	}
}

func TestComposeServiceDeniesOutOfScopeWithAuthzDenied(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	repo.seed(snapshot)
	audit := &fakeAudit{}
	denials := &fakeDenials{}
	service := newService(t, repo, audit, denials)
	actor := ownerActor(otherNode, false)
	_, err := service.GetSnapshot(context.Background(), actor, testNode, "shop", snapshot.Digest)
	if err == nil {
		t.Fatalf("an out-of-scope read was allowed")
	}
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Status != 403 || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("error = %v, want 403 permission_denied", err)
	}
	if len(denials.actions) != 1 || denials.actions[0] != domain.AuditActionAuthorizationDenied {
		t.Fatalf("denial audit = %+v", denials.actions)
	}
}

func TestComposeServiceRequiresPlanPermission(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	repo.seed(snapshot)
	audit := &fakeAudit{}
	denials := &fakeDenials{}
	service := newService(t, repo, audit, denials)
	viewer := app.Actor{
		Principal: domain.Principal{
			Kind: contract.PrincipalKindUser, ID: domain.UserID("24444444-4444-4444-8444-444444444444"),
			DisplayName: "viewer",
		},
		Permissions: []domain.Permission{domain.PermissionResourcesRead},
		Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: string(testNode)}},
	}
	if _, err := service.PlanRestore(context.Background(), viewer, testNode, "shop", snapshot.Digest); err == nil {
		t.Fatalf("a viewer created a restore plan")
	}
	if len(denials.actions) != 1 {
		t.Fatalf("denial was not recorded: %+v", denials.actions)
	}
}

func TestComposeServiceAuditsPlanAndApproval(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	repo.seed(snapshot)
	audit := &fakeAudit{}
	service := newService(t, repo, audit, &fakeDenials{})
	actor := ownerActor(testNode, true)
	plan, err := service.PlanRestore(context.Background(), actor, testNode, "shop", snapshot.Digest)
	if err != nil {
		t.Fatalf("plan restore: %v", err)
	}
	if !plan.DryRun || plan.PlanID == "" || plan.PlanID != plan.Fingerprint {
		t.Fatalf("plan = %+v", plan)
	}
	planned, found := audit.find(controlcompose.AuditActionComposeRestorePlanned)
	if !found {
		t.Fatalf("plan was not audited: %+v", audit.events)
	}
	if planned.Outcome != domain.AuditOutcomeSuccess || planned.Detail["plan_id"] != plan.PlanID {
		t.Fatalf("plan audit = %+v", planned)
	}
	if _, err := service.ApproveRestore(context.Background(), actor, plan.PlanID); err != nil {
		t.Fatalf("approve restore: %v", err)
	}
	if _, found := audit.find(controlcompose.AuditActionComposeRestoreApproved); !found {
		t.Fatalf("approval was not audited: %+v", audit.events)
	}
	for _, event := range audit.events {
		if strings.Contains(event.Action, "compose") && event.Actor.Principal.ID == "" {
			t.Fatalf("audit event lost its actor: %+v", event)
		}
	}
}

func TestComposeServiceApprovalNeedsFreshStepUp(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	repo.seed(snapshot)
	audit := &fakeAudit{}
	denials := &fakeDenials{}
	service := newService(t, repo, audit, denials)
	actor := ownerActor(testNode, true)
	plan, err := service.PlanRestore(context.Background(), actor, testNode, "shop", snapshot.Digest)
	if err != nil {
		t.Fatalf("plan restore: %v", err)
	}
	actor.StepUpAt = serviceNow.Add(-10 * time.Minute)
	_, err = service.ApproveRestore(context.Background(), actor, plan.PlanID)
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Status != 403 || authErr.Code != app.AuthCodeStepUpRequired {
		t.Fatalf("stale step-up error = %v", err)
	}
	if len(denials.reasons) != 1 || denials.reasons[0] != "step_up_required" {
		t.Fatalf("step-up denial = %+v", denials.reasons)
	}
	actor.StepUpMethod = ""
	_, err = service.ApproveRestore(context.Background(), actor, plan.PlanID)
	if authErr, ok := app.AsAuthError(err); !ok || authErr.Status != 403 {
		t.Fatalf("missing step-up error = %v", err)
	}
}

func TestComposeServiceRefusesAnIncompleteSnapshot(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", false)
	repo.seed(snapshot)
	audit := &fakeAudit{}
	service := newService(t, repo, audit, &fakeDenials{})
	_, err := service.PlanRestore(context.Background(), ownerActor(testNode, true), testNode, "shop", snapshot.Digest)
	if err == nil {
		t.Fatalf("an incomplete snapshot produced a plan")
	}
	if authErr, ok := app.AsAuthError(err); !ok || authErr.Status != 409 {
		t.Fatalf("incomplete snapshot error = %v", err)
	}
	refused, found := audit.find(controlcompose.AuditActionComposeRestoreRefused)
	if !found || refused.Outcome != domain.AuditOutcomeFailure {
		t.Fatalf("refusal was not audited: %+v", audit.events)
	}
}

func TestComposeServiceDiffIsReproducible(t *testing.T) {
	repo := newFakeRepository()
	from := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	to := buildSnapshot(t, testNode, "shop", "nginx:1.28", true)
	repo.seed(from)
	repo.seed(to)
	service := newService(t, repo, &fakeAudit{}, &fakeDenials{})
	actor := ownerActor(testNode, false)
	first, err := service.DiffSnapshots(context.Background(), actor, testNode, "shop", from.Digest, to.Digest)
	if err != nil {
		t.Fatalf("first diff: %v", err)
	}
	second, err := service.DiffSnapshots(context.Background(), actor, testNode, "shop", from.Digest, to.Digest)
	if err != nil {
		t.Fatalf("second diff: %v", err)
	}
	if first.Digest != second.Digest {
		t.Fatalf("diff digest is not reproducible")
	}
	if len(first.Services) != 1 || first.Services[0].Service != "web" {
		t.Fatalf("diff services = %+v", first.Services)
	}
	if _, err := service.GetSnapshot(context.Background(), actor, testNode, "shop", "sha256:missing"); err == nil {
		t.Fatalf("a missing snapshot was returned")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Status != 404 {
		t.Fatalf("missing snapshot error = %v", err)
	}
}

func TestComposeServiceApprovalRefusesAChangedPlan(t *testing.T) {
	repo := newFakeRepository()
	snapshot := buildSnapshot(t, testNode, "shop", "nginx:1.27", true)
	repo.seed(snapshot)
	service := newService(t, repo, &fakeAudit{}, &fakeDenials{})
	actor := ownerActor(testNode, true)
	plan, err := service.PlanRestore(context.Background(), actor, testNode, "shop", snapshot.Digest)
	if err != nil {
		t.Fatalf("plan restore: %v", err)
	}
	plan.Fingerprint = "sha256:changed"
	repo.plans[plan.PlanID] = plan
	if _, err := service.ApproveRestore(context.Background(), actor, plan.PlanID); err == nil {
		t.Fatalf("a changed plan was approved")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Status != 409 {
		t.Fatalf("changed plan error = %v", err)
	}
}
