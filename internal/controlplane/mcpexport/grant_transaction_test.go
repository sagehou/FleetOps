package mcpexport

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

var errAfterGrantAudit = errors.New("injected failure after grant audit append")

// Fail after both SQL writes so a separate commit of either row is observable.
type failGrantAudit struct {
	*controlplaneaudit.Service
}

func (a failGrantAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	if _, err := a.Service.RecordTx(ctx, repos, event); err != nil {
		return domain.AuditEvent{}, err
	}
	return domain.AuditEvent{}, errAfterGrantAudit
}

func (h *testHarness) grantConfig() Config {
	return Config{
		Jobs: h.jobs, Tasks: h.tasks, Agents: h.agents, Users: h.users, Nodes: h.nodes,
		NodeGroups: h.groups, Grants: h.grants, Snapshots: h.snapshots, Auditor: h.audit,
		Denials: h.denials, Clock: h.clock, NewID: h.newID,
	}
}

func TestExportGrantRequiresTransactionalWiring(t *testing.T) {
	h := newTestHarness(t)
	cfg := h.grantConfig()
	if _, err := New(cfg); err != nil {
		t.Fatalf("valid grant config: %v", err)
	}
	cfg.Grants = nil
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted missing grant store")
	}
	cfg.Grants = h.grants
	cfg.Auditor = nil
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted missing audit service")
	}
}

func TestExportGrantAuditTransaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newTestHarness(t)
	dir := t.TempDir()
	var store *sqlitestore.Store
	var audit *controlplaneaudit.Service
	reopen := func(fail bool) {
		t.Helper()
		if store != nil {
			if err := store.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
		}
		db, err := sqlitestore.New(ctx, sqlitestore.Config{
			Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
			BackupDirectory:  filepath.Join(dir, "backups"),
			RestoreWorkspace: filepath.Join(dir, "restore"),
			Clock:            h.clock,
		})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if _, err := db.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		store = db
		audit, err = controlplaneaudit.New(controlplaneaudit.Config{Store: db, Clock: h.clock})
		if err != nil {
			t.Fatalf("audit service: %v", err)
		}
		cfg := h.grantConfig()
		cfg.Grants = store
		cfg.Auditor = audit
		if fail {
			cfg.Auditor = failGrantAudit{audit}
		}
		h.service, err = New(cfg)
		if err != nil {
			t.Fatalf("export service: %v", err)
		}
	}
	head := func() persistence.AuditHead {
		t.Helper()
		value, err := store.Audit().AuditHead(ctx)
		if err != nil {
			t.Fatalf("audit head: %v", err)
		}
		return value
	}
	owner := h.ownerActor()
	input := app.ExportPreauthorizationInput{
		AgentID: "agent-1", ValidityDays: 90, Categories: []domain.EvidenceKind{domain.EvidenceKindLogFragment},
	}
	admin := owner
	admin.Role = domain.RoleAdmin
	admin.Principal.ID = "scoped-admin"
	admin.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n2"}}
	reopen(true)
	initial := head()
	if _, err := h.service.CreatePreauthorization(ctx, admin, input); err == nil {
		t.Fatal("unrelated admin created a grant")
	}
	if !h.audit.hasAction(domain.AuditActionAuthorizationDenied) {
		t.Fatal("out-of-scope creation did not record a denial")
	}
	failed, err := h.service.CreatePreauthorization(ctx, owner, input)
	if !errors.Is(err, errAfterGrantAudit) || failed.ID != "" {
		t.Fatalf("create returned grant %q, error %v", failed.ID, err)
	}
	checkEmpty := func() {
		t.Helper()
		grants, err := store.ExportAuthorizations().ListPreauthorizations(ctx, persistence.ExportAuthorizationFilter{}, persistence.Page{Limit: 10})
		if err != nil || len(grants.Items) != 0 || head() != initial {
			t.Fatalf("rolled-back creation changed the audit head or left %d grants: %v", len(grants.Items), err)
		}
	}
	checkEmpty()
	reopen(false)
	checkEmpty()
	grant, err := h.service.CreatePreauthorization(ctx, owner, input)
	if err != nil {
		t.Fatalf("retry create: %v", err)
	}
	created := head()
	if created.HeadSequence != initial.HeadSequence+1 {
		t.Fatal("expected exactly one committed grant event")
	}
	reopen(true)
	if _, err := h.service.RevokePreauthorization(ctx, admin, grant.ID, "outside scope"); err == nil {
		t.Fatal("unrelated admin revoked a grant")
	}
	if len(h.audit.eventsForAction(domain.AuditActionAuthorizationDenied)) != 2 {
		t.Fatal("expected separate scope denials for create and revoke")
	}
	failed, err = h.service.RevokePreauthorization(ctx, owner, grant.ID, "withdraw access")
	if !errors.Is(err, errAfterGrantAudit) || failed.ID != "" {
		t.Fatalf("revoke returned grant %q, error %v", failed.ID, err)
	}
	checkActive := func() {
		t.Helper()
		active, err := store.ExportAuthorizations().GetActivePreauthorization(ctx, grant.GranteeKind, grant.GranteeID, h.now)
		if err != nil || active.ID != grant.ID || active.RevokedAt != nil || head() != created {
			t.Fatalf("rolled-back revocation changed the grant or audit head: %v", err)
		}
	}
	checkActive()
	reopen(false)
	checkActive()
	start := make(chan struct{})
	type result struct {
		grant domain.ExportPreauthorization
		err   error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			value, err := h.service.RevokePreauthorization(ctx, owner, grant.ID, "withdraw access")
			results <- result{value, err}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || winner.grant.ID != grant.ID || winner.grant.RevokedAt == nil {
		t.Fatalf("retry revoke: %v", winner.err)
	}
	if authErr, ok := app.AsAuthError(loser.err); !ok || authErr.Code != app.AuthCodeConflict || loser.grant.ID != "" {
		t.Fatalf("second revoke: %v, want conflict with no grant", loser.err)
	}
	reopen(false)
	page, err := store.ExportAuthorizations().ListPreauthorizations(ctx, persistence.ExportAuthorizationFilter{}, persistence.Page{Limit: 10})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != grant.ID || page.Items[0].RevokedAt == nil {
		t.Fatalf("expected one revoked grant after restart: %v", err)
	}
	for i, action := range []string{domain.AuditActionEvidenceExportPreauthorized, domain.AuditActionEvidenceExportPreauthorizationRevoked} {
		event, err := store.Audit().GetAuditEvent(ctx, initial.NextSequence+int64(i))
		if err != nil || event.Action != action || event.Outcome != contract.AuditOutcomeSuccess ||
			event.Detail["grant_id"] != grant.ID || event.Detail["agent_id"] != grant.GranteeID ||
			event.Actor.Principal.ID != owner.Principal.ID || len(event.Target) != 1 || event.Target[0] != grant.Scope[0] {
			t.Fatalf("audit binding for %s: %+v, %v", action, event, err)
		}
	}
	owner.Permissions = append(owner.Permissions, domain.PermissionAuditRead)
	report, err := audit.VerifyChain(ctx, owner, app.AuditVerificationOptions{})
	if err != nil || report.Status != domain.AuditVerificationVerified || report.Truncated ||
		report.CheckedEvents != 2 || report.HeadHash != head().HeadHash {
		t.Fatalf("verify grant audit: %+v, %v", report, err)
	}
}
