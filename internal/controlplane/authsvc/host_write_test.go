package authsvc_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestRoleReductionPrunesAgentWrites(t *testing.T) {
	ctx := t.Context()
	audit := &profileAudit{}
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) { cfg.Audit = audit })
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	admin, session := createUser(t, service, clock, owner, "grant-admin", domain.RoleAdmin)
	first, _ := createUser(t, service, clock, owner, "first-operator", domain.RoleOperator)
	second, _ := createUser(t, service, clock, owner, "second-operator", domain.RoleOperator)
	write := domain.PermissionSystemdUnitWrite
	read := domain.PermissionResourcesRead
	createRole := func(name string) domain.CustomRoleID {
		t.Helper()
		role, err := service.CreateRole(ctx, owner, app.RoleCreateInput{Name: name, Permissions: []domain.Permission{write}})
		if err != nil {
			t.Fatal(err)
		}
		return role.ID
	}
	bind := func(userID domain.UserID, roleID domain.CustomRoleID, assigned bool) {
		t.Helper()
		if _, err := service.AssignCustomRole(ctx, owner, userID, roleID, assigned); err != nil {
			t.Fatal(err)
		}
	}
	shared := createRole("shared-writer")
	other := createRole("other-writer")
	bind(first.User.ID, shared, true)
	bind(second.User.ID, shared, true)
	bind(second.User.ID, other, true)
	// Give the first account more identities than a single list page. Include
	// one snapshot that will become explicitly empty.
	agents := make([]string, 203)
	now := clock.Now()
	err := store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for i := range agents {
			userID := first.User.ID
			switch i {
			case 201:
				userID = second.User.ID
			case 202:
				userID = admin.User.ID
			}
			node, err := domain.NewNode(fmt.Sprintf("29700000-0000-4000-8000-%012d", i), fmt.Sprintf("node-%d", i), now)
			if err != nil {
				return err
			}
			if err := repos.Nodes().CreateNode(ctx, *node); err != nil {
				return err
			}
			agents[i] = fmt.Sprintf("29700001-0000-4000-8000-%012d", i)
			agent, err := domain.NewAgentIdentity(agents[i], node.ID, fmt.Sprintf("fingerprint-%d", i), contract.AgentKeyAlgorithmMLDsaX65, now)
			if err != nil {
				return err
			}
			if err := repos.Agents().CreateAgentIdentity(ctx, *agent, userID); err != nil {
				return err
			}
			grants := []domain.Permission{read, write}
			if i == 0 {
				grants = []domain.Permission{write}
			}
			if err := repos.RBAC().SetAgentPermissionGrants(ctx, agents[i], grants, owner.User.ID, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertGrants := func(index int, want ...domain.Permission) {
		t.Helper()
		id := agents[index]
		grants, err := store.RBAC().ListAgentPermissionGrants(ctx, id)
		if err != nil || !slices.Equal(grants, want) {
			t.Fatalf("Agent %d grants = %v, want %v, err=%v", index, grants, want, err)
		}
		marked, err := store.RBAC().AgentPermissionSnapshotExists(ctx, id)
		if err != nil || !marked {
			t.Fatalf("Agent %d missing snapshot marker: %v", index, err)
		}
	}

	if _, err := store.RBAC().RemoveAgentHostWrites(ctx, first.User.ID, nil, []domain.Permission{write, read}); !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("expected rejection of mixed removal: %v", err)
	}
	assertGrants(200, read, write)

	operator := domain.RoleOperator
	audit.fail = true
	if _, err := service.UpdateUser(ctx, owner, admin.User.ID, app.UserPatchInput{Role: &operator}); err == nil {
		t.Fatal("expected audit failure")
	}
	audit.fail = false
	assertGrants(202, read, write)
	if _, err := service.UpdateUser(ctx, owner, admin.User.ID, app.UserPatchInput{Role: &operator}); err != nil {
		t.Fatal(err)
	}
	if audit.event.Detail["removed_host_write_grants"] != 1 {
		t.Fatal("missing removal count after successful retry")
	}
	stale := contextFor(session)
	if _, err := service.UpdateRole(ctx, stale, shared, app.RoleCreateInput{Permissions: []domain.Permission{read}}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Fatalf("stale administrator edited role: %v", err)
	}
	if _, err := service.AssignCustomRole(ctx, stale, first.User.ID, shared, false); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Fatalf("stale administrator unbound role: %v", err)
	}
	assertGrants(200, read, write)
	adminRole := domain.RoleAdmin
	if _, err := service.UpdateUser(ctx, owner, admin.User.ID, app.UserPatchInput{Role: &adminRole}); err != nil {
		t.Fatal(err)
	}
	assertGrants(202, read)

	edit := func(p domain.Permission) {
		t.Helper()
		if _, err := service.UpdateRole(ctx, owner, shared, app.RoleCreateInput{Permissions: []domain.Permission{p}}); err != nil {
			t.Fatal(err)
		}
	}
	edit(read)
	assertGrants(0)
	assertGrants(200, read)
	assertGrants(201, read, write)
	edit(write)
	assertGrants(200, read)
	bind(second.User.ID, other, false)
	assertGrants(201, read, write)
	if err := service.ArchiveRole(ctx, owner, shared); err != nil {
		t.Fatal(err)
	}
	assertGrants(201, read)

	bind(second.User.ID, other, true)
	assertGrants(201, read)
	if err := store.RBAC().SetAgentPermissionGrants(ctx, agents[201], []domain.Permission{read, write}, owner.User.ID, now); err != nil {
		t.Fatal(err)
	}
	bind(second.User.ID, other, false)
	assertGrants(201, read)

	path := store.Path()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = sqlitestore.New(ctx, sqlitestore.Config{Path: path, BackupDirectory: t.TempDir(), RestoreWorkspace: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	assertGrants(0)
	for i := 1; i < len(agents); i++ {
		assertGrants(i, read)
	}
}
