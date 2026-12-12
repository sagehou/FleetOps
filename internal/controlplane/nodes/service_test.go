package nodes_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/nodes"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func newService(t *testing.T) (*nodes.Service, *sqlitestore.Store, app.Actor) {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := domain.UserID("11111111-1111-4111-8111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "owner", DisplayName: "Owner", Status: persistence.UserStatusActive,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	service, err := nodes.New(nodes.Config{Store: store})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	return service, store, app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: userID, DisplayName: "owner"},
		Role:      domain.RoleOwner,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
}

func TestCreateNodeIsIdempotentAndPending(t *testing.T) {
	t.Parallel()
	service, _, actor := newService(t)
	input := app.NodeCreateInput{DisplayName: "web-1", Hostname: "web-1.example", Tags: []string{"edge"}, IdempotencyKey: "node-create-1"}
	first, err := service.CreateNode(context.Background(), actor, input)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if first.Value.Status() != contract.NodeStatusPending || first.Replayed {
		t.Fatalf("first node = %q replayed=%v", first.Value.Status(), first.Replayed)
	}
	second, err := service.CreateNode(context.Background(), actor, input)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !second.Replayed || second.Value.ID != first.Value.ID {
		t.Fatalf("replay did not return the original node")
	}
	input.DisplayName = "changed"
	if _, err := service.CreateNode(context.Background(), actor, input); !isCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("different body error = %v, want idempotency conflict", err)
	}
}

func TestNodeAuthorizationAndEnrollmentTrigger(t *testing.T) {
	t.Parallel()
	service, store, actor := newService(t)
	created, err := service.CreateNode(context.Background(), actor, app.NodeCreateInput{
		DisplayName: "web-2", IdempotencyKey: "node-create-2",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	viewer := actor
	viewer.Role = domain.RoleViewer
	if _, err := service.CreateNode(context.Background(), viewer, app.NodeCreateInput{
		DisplayName: "denied", IdempotencyKey: "node-create-3",
	}); !isCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("viewer create error = %v, want permission denied", err)
	}
	if _, err := service.TransitionNode(context.Background(), actor, created.Value.ID, "enrollment_completed", ""); !isCode(err, app.AuthCodeConflict) {
		t.Fatalf("direct enrollment trigger error = %v, want conflict", err)
	}
	node, err := store.Nodes().GetNode(context.Background(), created.Value.ID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if node.Status() != contract.NodeStatusPending {
		t.Fatalf("node status = %q, want pending", node.Status())
	}
}

func isCode(err error, code string) bool {
	var authErr *app.AuthError
	if !errors.As(err, &authErr) {
		return false
	}
	return authErr.Code == code
}
