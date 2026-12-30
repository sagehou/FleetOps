package tasks_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func grantRollbackKeyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func grantRollbackIdempotencyRecord(t *testing.T, h *harness, key string) (persistence.IdempotencyRecord, error) {
	t.Helper()
	return h.store.Auth().GetIdempotency(t.Context(), testUserID, "agent.grants/"+testAgentID, grantRollbackKeyHash(key))
}

func grantRollbackAuditCount(t *testing.T, h *harness, action, trigger string) int {
	t.Helper()
	query := `SELECT count(*) FROM audit_events WHERE action = ?`
	args := []any{action}
	if trigger != "" {
		query += ` AND json_extract(detail, '$.trigger') = ?`
		args = append(args, trigger)
	}
	var count int
	if err := h.store.Database().Reader().QueryRowContext(t.Context(), query, args...).Scan(&count); err != nil {
		t.Fatalf("count %s audit events: %v", action, err)
	}
	return count
}

func TestGrantReplayRollbackAndRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fault := &secondPageAuditFailure{}
	h := newHarnessWith(t, func(cfg *tasks.Config) {
		fault.AuditTxRecorder = cfg.AuditTx
		cfg.AuditTx = fault
	})
	seedGrantChange(t, h)
	const count = persistence.MaxPageLimit + 1
	want := seedRevocationBatch(t, h, count)
	want[fmt.Sprintf("abcd0000-0000-4000-8000-%012d", count+1)] = contract.TaskStatusCancelled
	cancelled := 0
	for _, status := range want {
		if status == contract.TaskStatusCancelled || status == contract.TaskStatusCancelling {
			cancelled++
		}
	}
	admin := operator()
	admin.Role = domain.RoleAdmin
	service := newAgentService(t, h)
	base, explicitBefore, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	beforeScopes, err := h.store.RBAC().ListAgentScopeGrants(ctx, testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	beforePermissions, err := h.store.RBAC().ListAgentPermissionGrants(ctx, testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	if !explicitBefore || !slices.Equal(beforeScopes, []domain.ResourceScope{domain.InstanceScope()}) ||
		!slices.Equal(beforePermissions, []domain.Permission{domain.PermissionSystemdUnitWrite}) {
		t.Fatalf("unexpected seeded grant: version=%d explicit=%t scopes=%v permissions=%v",
			base, explicitBefore, beforeScopes, beforePermissions)
	}
	headBefore, err := h.store.Audit().AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const key = "scope-04"
	clearRequest := app.AgentGrantInput{Scopes: []domain.ResourceScope{}, IdempotencyKey: key}
	events := h.events.Subscribe(ctx)

	first, err := service.ReplaceGrants(ctx, admin, testAgentID, clearRequest, base)
	if err == nil || first.Replayed || first.Value.Version != 0 || fault.calls != count {
		t.Fatalf("failed grant replacement: err=%v replayed=%t value=%+v audit calls=%d",
			err, first.Replayed, first.Value, fault.calls)
	}
	select {
	case event := <-events:
		t.Fatalf("published a rolled-back change for %s", event.TaskID)
	default:
	}
	checkRevocationBatch(t, h, want, false)
	version, explicit, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil || version != base || explicit != explicitBefore {
		t.Fatalf("grant version was not rolled back: version=%d explicit=%t err=%v", version, explicit, err)
	}
	snapshot, err := h.store.RBAC().AgentPermissionSnapshotExists(ctx, testAgentID)
	if err != nil || !snapshot {
		t.Fatalf("permission snapshot marker was not rolled back: exists=%t err=%v", snapshot, err)
	}
	scopes, err := h.store.RBAC().ListAgentScopeGrants(ctx, testAgentID)
	if err != nil || !slices.Equal(scopes, beforeScopes) {
		t.Fatalf("scopes were not rolled back: %v, %v", scopes, err)
	}
	permissions, err := h.store.RBAC().ListAgentPermissionGrants(ctx, testAgentID)
	if err != nil || !slices.Equal(permissions, beforePermissions) {
		t.Fatalf("permissions were not rolled back: %v, %v", permissions, err)
	}
	if got := grantRollbackAuditCount(t, h, domain.AuditActionAgentGrantsChanged, ""); got != 0 {
		t.Fatalf("rolled-back grant change audit events = %d, want 0", got)
	}
	if got := grantRollbackAuditCount(t, h, domain.AuditActionTaskTransitioned, "permission_revoked"); got != 0 {
		t.Fatalf("rolled-back task audit events = %d, want 0", got)
	}
	if record, err := grantRollbackIdempotencyRecord(t, h, key); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("rolled-back idempotency record: %+v err=%v", record, err)
	}
	headAfterRollback, err := h.store.Audit().AuditHead(ctx)
	if err != nil || headAfterRollback.HeadSequence != headBefore.HeadSequence ||
		headAfterRollback.HeadHash != headBefore.HeadHash || headAfterRollback.NextSequence != headBefore.NextSequence {
		t.Fatalf("rolled-back audit head changed: before=%+v after=%+v err=%v",
			headBefore, headAfterRollback, err)
	}

	h = reopenClaimReplayHarness(t, h)
	service = newAgentService(t, h)
	version, explicit, err = h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil || version != base || explicit != explicitBefore {
		t.Fatalf("restart changed rolled-back version: version=%d explicit=%t err=%v", version, explicit, err)
	}
	scopes, err = h.store.RBAC().ListAgentScopeGrants(ctx, testAgentID)
	if err != nil || !slices.Equal(scopes, beforeScopes) {
		t.Fatalf("restart changed rolled-back scopes: %v, %v", scopes, err)
	}
	if record, err := grantRollbackIdempotencyRecord(t, h, key); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("restart resurrected idempotency record: %+v err=%v", record, err)
	}
	checkRevocationBatch(t, h, want, false)

	first, err = service.ReplaceGrants(ctx, admin, testAgentID, clearRequest, base)
	if err != nil || first.Replayed || first.Value.AgentID != testAgentID ||
		first.Value.Version <= base || !first.Value.PermissionsExplicit || !first.Value.ScopesExplicit ||
		len(first.Value.Scopes) != 0 || !slices.Equal(first.Value.Permissions, beforePermissions) {
		t.Fatalf("retry after restart: replayed=%t value=%+v err=%v", first.Replayed, first.Value, err)
	}
	version, explicit, err = h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil || version != first.Value.Version || !explicit {
		t.Fatalf("committed grant version: version=%d explicit=%t err=%v", version, explicit, err)
	}
	scopes, err = h.store.RBAC().ListAgentScopeGrants(ctx, testAgentID)
	if err != nil || len(scopes) != 0 {
		t.Fatalf("committed scopes: %v, %v", scopes, err)
	}
	permissions, err = h.store.RBAC().ListAgentPermissionGrants(ctx, testAgentID)
	if err != nil || !slices.Equal(permissions, beforePermissions) {
		t.Fatalf("committed permissions changed: %v, %v", permissions, err)
	}
	actor, err := service.ResolveAgentActor(ctx, testAgentID)
	if err != nil || len(actor.Scopes) != 0 {
		t.Fatalf("cleared scope still resolves: %v, %v", actor.Scopes, err)
	}
	checkRevocationBatch(t, h, want, true)
	if got := grantRollbackAuditCount(t, h, domain.AuditActionAgentGrantsChanged, ""); got != 1 {
		t.Fatalf("committed grant change audit events = %d, want 1", got)
	}
	if got := grantRollbackAuditCount(t, h, domain.AuditActionTaskTransitioned, "permission_revoked"); got != cancelled {
		t.Fatalf("committed task audit events = %d, want %d", got, cancelled)
	}
	saved, err := grantRollbackIdempotencyRecord(t, h, key)
	if err != nil || saved.StatusCode != 200 || saved.CreatedAt.IsZero() {
		t.Fatalf("committed idempotency record: %+v err=%v", saved, err)
	}
	headCommitted, err := h.store.Audit().AuditHead(ctx)
	if err != nil || headCommitted.HeadSequence != headBefore.HeadSequence+int64(cancelled+1) {
		t.Fatalf("committed audit head = %+v, want sequence %d: %v",
			headCommitted, headBefore.HeadSequence+int64(cancelled+1), err)
	}

	replay, err := service.ReplaceGrants(ctx, admin, testAgentID, clearRequest, base)
	if err != nil || !replay.Replayed || !reflect.DeepEqual(replay.Value, first.Value) {
		t.Fatalf("idempotent replay: replayed=%t value=%+v err=%v", replay.Replayed, replay.Value, err)
	}
	version, explicit, err = h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil || version != first.Value.Version || !explicit {
		t.Fatalf("replay changed grant version: version=%d explicit=%t err=%v", version, explicit, err)
	}
	scopes, err = h.store.RBAC().ListAgentScopeGrants(ctx, testAgentID)
	if err != nil || len(scopes) != 0 {
		t.Fatalf("replay changed scopes: %v, %v", scopes, err)
	}
	checkRevocationBatch(t, h, want, true)
	if got := grantRollbackAuditCount(t, h, domain.AuditActionAgentGrantsChanged, ""); got != 1 {
		t.Fatalf("replayed grant change audit events = %d, want 1", got)
	}
	if got := grantRollbackAuditCount(t, h, domain.AuditActionTaskTransitioned, "permission_revoked"); got != cancelled {
		t.Fatalf("replayed task audit events = %d, want %d", got, cancelled)
	}
	replayedRecord, err := grantRollbackIdempotencyRecord(t, h, key)
	if err != nil || !reflect.DeepEqual(replayedRecord, saved) {
		t.Fatalf("replay rewrote idempotency record: before=%+v after=%+v err=%v", saved, replayedRecord, err)
	}
	headReplayed, err := h.store.Audit().AuditHead(ctx)
	if err != nil || headReplayed.HeadSequence != headCommitted.HeadSequence ||
		headReplayed.HeadHash != headCommitted.HeadHash || headReplayed.NextSequence != headCommitted.NextSequence {
		t.Fatalf("replay changed audit head: before=%+v after=%+v err=%v", headCommitted, headReplayed, err)
	}
}
