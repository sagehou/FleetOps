package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/auth"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Fail after the account audit has been appended, so every pending change
// must be rolled back, including the task transitions and Agent keys.
type disableAudit struct {
	authsvc.AuditRecorder
	fail bool
}

func (a *disableAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	recorded, err := a.AuditRecorder.RecordTx(ctx, repos, event)
	if err == nil && a.fail && event.Action == domain.AuditActionUserUpdated {
		return domain.AuditEvent{}, persistence.ErrDiskFull
	}
	return recorded, err
}

func TestDisableUserStopsTasks(t *testing.T) {
	c := newCase(t, "disable-user-stops-tasks", "e2e", "#145", "identity.8",
		"disabling an account revokes access and stops only affected work")
	ctx := t.Context()
	dir := t.TempDir()
	writer := &disableAudit{}
	open := func() (*sqlitestore.Store, *authsvc.Service, http.Handler) {
		store, err := sqlitestore.New(ctx, sqlitestore.Config{
			Path:             filepath.Join(dir, "controlplane.sqlite"),
			BackupDirectory:  filepath.Join(dir, "backups"),
			RestoreWorkspace: filepath.Join(dir, "restore"),
		})
		c.NoError(err, "open store")
		_, err = store.Migrate(ctx)
		c.NoError(err, "migrate")
		audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
		c.NoError(err, "build audit service")
		engine, err := tasks.New(tasks.Config{Store: store, AuditTx: audit, Tx: store, ReadTx: store})
		c.NoError(err, "build task engine")
		writer.AuditRecorder = audit
		service, err := authsvc.New(store, authsvc.Config{Audit: writer, RevokeUserTasksTx: engine.RevokeUserTasksTx})
		c.NoError(err, "build auth service")
		handler, err := httpapi.New(service, service, service, httpapi.Config{
			PublicOrigin: disableOrigin, Tasks: engine, Plans: engine, Denials: service,
		})
		c.NoError(err, "build user handler")
		return store, service, handler
	}
	store, service, handler := open()
	defer func() { _ = store.Close() }()
	state, err := service.SetupState(ctx)
	c.NoError(err, "create instance")
	now := time.Now().UTC()
	subject := seedDisableAccount(c, store, state.InstanceID, 1, domain.RoleOperator, now)
	admin := seedDisableAccount(c, store, state.InstanceID, 2, domain.RoleOwner, now)
	_, err = service.Authenticate(ctx, subject.token, disableOrigin)
	c.NoError(err, "subject session before disable")

	// A previous revoked identity on the administrator's node does not
	// entitle the disable operation to cancel replacement work there.
	earlier := now.Add(-time.Hour)
	old, err := domain.NewAgentIdentity("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", admin.node.ID,
		"historical", contract.AgentKeyAlgorithmMLDsaX65, earlier)
	c.NoError(err, "historical Agent")
	c.NoError(old.ApplyTrigger("enrollment_consumed", earlier), "activate historical identity")
	c.NoError(old.ApplyTrigger("revoked", earlier), "retire historical identity")
	c.NoError(store.Agents().CreateAgentIdentity(ctx, *old, subject.user.ID), "record historical identity")
	checkTasks := seedDisableTasks(c, store, subject, admin, now)
	patch := func(caller disableAccount, status string, want int) {
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/users/"+subject.user.ID,
			strings.NewReader(`{"status":"`+status+`"}`))
		req.Header.Set("Origin", disableOrigin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", auth.CSRFToken(caller.session.CSRFSecret, caller.session.ID))
		req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: caller.token})
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		c.Require(resp.Code == want, "PATCH user returned %d, want %d", resp.Code, want)
	}
	patch(subject, "disabled", http.StatusForbidden)
	checkTasks(store, false)
	writer.fail = true
	patch(admin, "disabled", http.StatusServiceUnavailable)
	writer.fail = false
	checkTasks(store, false)
	_, err = service.Authenticate(ctx, subject.token, disableOrigin)
	c.NoError(err, "session after rollback")
	checkDisableGrants(c, store, subject, true)
	c.Step("failure after appending the account audit rolled back access, Agent key, role, tasks and audits")
	patch(admin, "disabled", http.StatusOK)
	checkTasks(store, true)
	c.Step("authenticated PATCH denied the operator and accepted the Owner; queued, pending and claimed work cancelled, running work stopping")
	checkAccess := func(active bool) {
		account, err := store.Users().GetUser(ctx, subject.user.ID)
		c.NoError(err, "read subject")
		c.Require((account.Status == persistence.UserStatusActive) == active, "unexpected subject status")
		for _, person := range []disableAccount{subject, admin} {
			independent := person.user.ID == admin.user.ID
			_, err := service.Authenticate(ctx, person.token, disableOrigin)
			c.Require((err == nil) == independent, "unexpected session access")
			session, err := store.Auth().GetSessionByID(ctx, person.session.ID)
			c.NoError(err, "read session")
			c.Require((session.RevokedAt == nil) == independent, "wrong session revoked")
			checkDisableGrants(c, store, person, independent)
		}
	}
	checkAccess(false)
	c.NoError(store.Close(), "close before restart")
	store, service, handler = open()
	checkAccess(false)
	checkTasks(store, true)
	patch(admin, "active", http.StatusOK)
	checkAccess(true)
	checkTasks(store, true)
	c.Step("reopened SQLite and re-enabled account without restoring sessions, enrollments, Agent grants, scopes or stopped tasks")
	c.Pass()
}

func checkDisableGrants(c *caseRecorder, store *sqlitestore.Store, person disableAccount, granted bool) {
	ctx := c.t.Context()
	agent, err := store.Agents().GetAgentIdentity(ctx, person.agent.ID)
	c.NoError(err, "read identity")
	keys, err := store.Agents().ListAgentIdentityKeys(ctx, person.agent.ID)
	c.NoError(err, "read key history")
	c.Require(len(keys) == 1, "unexpected key history length")
	enrollment, err := store.Enrollments().GetEnrollment(ctx, person.enrollment)
	c.NoError(err, "read enrollment")
	grants, err := store.Auth().GetAuthorization(ctx, person.user.ID)
	c.NoError(err, "read grants")
	roles, err := store.RBAC().ListUserCustomRoles(ctx, person.user.ID)
	c.NoError(err, "read role bindings")
	if granted {
		c.Require(agent.IsActive() && enrollment.Status() == contract.EnrollmentStatusIssued &&
			keys[0].Status == domain.AgentKeyStatusActive && len(grants.Scopes) == 1 && len(roles) == 1,
			"account unexpectedly lost access")
	} else {
		c.Require(agent.Status() == contract.AgentIdentityStatusRevoked && keys[0].Status == domain.AgentKeyStatusRevoked &&
			enrollment.Status() == contract.EnrollmentStatusRevoked && len(grants.Scopes) == 0 && len(roles) == 0,
			"old Agent, key, enrollment, custom role or scopes survived")
	}
}

const disableOrigin = "https://fleetops.test"

type disableAccount struct {
	user       domain.Principal
	agent      domain.Principal
	node       domain.ResourceScope
	enrollment string
	token      string
	session    persistence.SessionRecord
}

func seedDisableAccount(c *caseRecorder, store *sqlitestore.Store, instance string, n int, role domain.Role, now time.Time) disableAccount {
	ctx := c.t.Context()
	id := func(i int) string { return fmt.Sprintf("aaaa0000-0000-4000-8000-%012d", n*10+i) }
	name := fmt.Sprintf("account-%d", n)
	person := disableAccount{
		user:       domain.Principal{Kind: contract.PrincipalKindUser, ID: id(1)},
		agent:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: id(2)},
		node:       domain.ResourceScope{Type: contract.ScopeTypeNode, ID: id(3)},
		enrollment: id(4),
	}
	c.NoError(store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: person.user.ID, Username: name, DisplayName: name, Status: persistence.UserStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}), "create user")
	c.NoError(store.Auth().SetRole(ctx, person.user.ID, role, person.user.ID, now), "grant role")
	c.NoError(store.Auth().SetScopes(ctx, person.user.ID, []domain.ResourceScope{domain.InstanceScope()}), "grant scope")
	roleID := id(6)
	c.NoError(store.RBAC().CreateCustomRole(ctx, domain.CustomRole{
		ID: roleID, Name: "read-" + name, Permissions: []domain.Permission{domain.PermissionTasksRead},
		CreatedBy: person.user.ID, CreatedAt: now, UpdatedAt: now,
	}), "store custom role")
	c.NoError(store.RBAC().SetUserCustomRoles(ctx, person.user.ID, []domain.CustomRoleID{roleID}, person.user.ID, now), "bind custom role")
	node, err := domain.NewNode(person.node.ID, name, now)
	c.NoError(err, "create node")
	c.NoError(node.ApplyTrigger("enrollment_completed", now), "activate node")
	c.NoError(store.Nodes().CreateNode(ctx, *node), "store node")
	agent, err := domain.NewAgentIdentity(person.agent.ID, node.ID, name, contract.AgentKeyAlgorithmMLDsaX65, now)
	c.NoError(err, "create Agent")
	c.NoError(agent.ApplyTrigger("enrollment_consumed", now), "activate Agent")
	agent.PublicKey = "synthetic-public-key-" + name
	c.NoError(store.Agents().CreateAgentIdentity(ctx, *agent, person.user.ID), "store Agent")
	enrollment, err := domain.NewEnrollment(person.enrollment, node.ID, now.Add(time.Hour), person.user, now)
	c.NoError(err, "create enrollment")
	c.NoError(store.Enrollments().CreateEnrollment(ctx, *enrollment, auth.Digest(person.enrollment)), "store enrollment")
	person.token, err = auth.NewToken(auth.TokenBytes)
	c.NoError(err, "create session token")
	secret, err := auth.NewCSRFSecret()
	c.NoError(err, "create CSRF secret")
	person.session = persistence.SessionRecord{
		ID: id(5), UserID: person.user.ID, TokenHash: auth.Digest(person.token), CSRFSecret: secret,
		InstanceID: instance, BoundOrigin: disableOrigin, CreatedAt: now, LastSeenAt: now, MFAAt: now,
		IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour),
	}
	c.NoError(store.Auth().InsertSession(ctx, person.session), "store session")
	return person
}

func seedDisableTasks(c *caseRecorder, store *sqlitestore.Store, subject, admin disableAccount, now time.Time) func(*sqlitestore.Store, bool) {
	ctx := c.t.Context()
	instance := domain.InstanceScope()
	group := domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	cases := []struct {
		creator domain.Principal
		target  domain.ResourceScope
		lease   string
		before  domain.TaskStatus
		after   domain.TaskStatus
	}{
		{subject.user, admin.node, "", contract.TaskStatusQueued, contract.TaskStatusCancelled},
		{subject.agent, instance, "", contract.TaskStatusAwaitingApproval, contract.TaskStatusCancelled},
		{admin.user, subject.node, "", contract.TaskStatusApproved, contract.TaskStatusCancelled},
		{admin.user, instance, subject.agent.ID, contract.TaskStatusClaimed, contract.TaskStatusCancelled},
		{admin.user, group, subject.agent.ID, contract.TaskStatusRunning, contract.TaskStatusCancelling},
		{subject.user, admin.node, admin.agent.ID, contract.TaskStatusRunning, contract.TaskStatusCancelling},
		{admin.user, admin.node, "", contract.TaskStatusApproved, contract.TaskStatusApproved},
		{admin.user, group, "", contract.TaskStatusApproved, contract.TaskStatusApproved},
		{admin.user, instance, "", contract.TaskStatusApproved, contract.TaskStatusApproved},
		{admin.agent, instance, admin.agent.ID, contract.TaskStatusClaimed, contract.TaskStatusClaimed},
		{subject.user, subject.node, "", contract.TaskStatusUnknown, contract.TaskStatusUnknown},
		{subject.user, subject.node, subject.agent.ID, contract.TaskStatusCancelling, contract.TaskStatusCancelling},
	}
	id := func(i int) string { return fmt.Sprintf("cccc0000-0000-4000-8000-%012d", i) }
	expires := now.Add(time.Hour)
	for i, row := range cases {
		task, err := domain.HydrateTask(id(i), contract.TaskStatusApproved, "systemd.restart", contract.RiskLevelHigh, row.creator)
		c.NoError(err, "hydrate task")
		task.Targets = []domain.ResourceScope{row.target}
		task.CreatedAt, task.UpdatedAt, task.ExpiresAt = now, now, &expires
		c.NoError(store.Tasks().CreateTask(ctx, *task), "store task")
		if row.before == contract.TaskStatusApproved {
			continue
		}
		current, err := domain.HydrateTask(id(i), row.before, task.Type, task.Risk, row.creator)
		c.NoError(err, "hydrate existing state")
		current.UpdatedAt = now
		if row.lease != "" {
			current.ClaimedByAgentID, current.LeaseExpiresAt = &row.lease, &expires
		}
		if row.before == contract.TaskStatusUnknown {
			current.UnknownReason = "lost_contact"
		}
		if row.before == contract.TaskStatusCancelling {
			current.CancellationRequested = &now
		}
		c.NoError(store.Tasks().SetTaskState(ctx, *current, contract.TaskStatusApproved), "seed existing state")
	}
	return func(db *sqlitestore.Store, disabled bool) {
		var edits, stopped int
		c.NoError(db.Database().Reader().QueryRowContext(ctx,
			`SELECT count(*), coalesce(sum(json_extract(detail, '$.revoked_tasks')), 0)
			   FROM audit_events WHERE action = ? AND json_extract(detail, '$.status') = 'disabled'`,
			domain.AuditActionUserUpdated).Scan(&edits, &stopped), "read disable audits")
		if disabled {
			c.Require(edits == 1 && stopped == 6, "got %d edits and %d stopped tasks", edits, stopped)
		} else {
			c.Require(edits == 0, "uncommitted disable audit")
		}
		for i, row := range cases {
			task, err := db.Tasks().GetTask(ctx, id(i))
			c.NoError(err, "read task")
			want, changes := row.before, 0
			if disabled && row.after != row.before {
				want, changes = row.after, 1
				c.Require(task.CancellationRequested != nil, "missing stop request for case %d", i)
			}
			c.Require(task.Status() == want, "case %d got %s, want %s", i, task.Status(), want)
			trigger := "permission_revoked"
			if row.before == contract.TaskStatusQueued {
				trigger = "cancelled_before_start"
			}
			var audits int
			c.NoError(db.Database().Reader().QueryRowContext(ctx,
				`SELECT count(*) FROM audit_events WHERE task_id = ? AND action = ?
				  AND json_extract(detail, '$.reason_code') = 'owner_disabled' AND json_extract(detail, '$.trigger') = ?`,
				id(i), domain.AuditActionTaskTransitioned, trigger).Scan(&audits), "read task audits")
			c.Require(audits == changes, "case %d has %d transitions, want %d", i, audits, changes)
		}
	}
}
