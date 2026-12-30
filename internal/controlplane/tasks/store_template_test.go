package tasks_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func taskStoreConfig(dir string) sqlitestore.Config {
	return sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	}
}

// Only the bytes of a closed, migrated database are shared. Each harness
// still opens a private WAL database and seeds its own identities and events.
var taskStoreTemplate = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "fleetops-task-template-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx := context.Background()
	cfg := taskStoreConfig(dir)
	store, err := sqlitestore.New(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if _, err := store.Migrate(ctx); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	checkpoint, err := store.Checkpoint(ctx, persistence.CheckpointTruncate)
	if err := errors.Join(err, store.Close()); err != nil {
		return nil, err
	}
	if checkpoint.Busy != 0 || checkpoint.LogFrames != 0 {
		return nil, fmt.Errorf("incomplete task template checkpoint: %+v", checkpoint)
	}
	return os.ReadFile(cfg.Path)
})

func newTaskTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	image, err := taskStoreTemplate()
	if err != nil {
		t.Fatalf("build migrated task template: %v", err)
	}
	cfg := taskStoreConfig(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(cfg.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Path, image, 0o600); err != nil {
		t.Fatal(err)
	}
	return openTaskTestStore(t, cfg)
}

func openTaskTestStore(t *testing.T, cfg sqlitestore.Config) *sqlitestore.Store {
	t.Helper()
	store, err := sqlitestore.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close task store: %v", err)
		}
	})
	return store
}

func TestTaskStoreTemplateIsolation(t *testing.T) {
	ctx := context.Background()
	t.Run("copies", func(t *testing.T) {
		for _, username := range []string{"first", "second"} {
			t.Run(username, func(t *testing.T) {
				t.Parallel()
				store := newTaskTestStore(t)
				migration, err := store.Migrate(ctx)
				if err != nil || !migration.NoOp || migration.From == 0 || migration.From != migration.Latest {
					t.Fatalf("copy requires migration: %+v %v", migration, err)
				}
				if err := store.Users().CreateUser(ctx, persistence.UserAccount{
					ID: testUserID, Username: username, DisplayName: username, Status: persistence.UserStatusActive,
				}); err != nil {
					t.Fatal(err)
				}
				dir := filepath.Dir(filepath.Dir(store.Path()))
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				reopened := openTaskTestStore(t, taskStoreConfig(dir))
				user, err := reopened.Users().GetUser(ctx, testUserID)
				if err != nil || user.Username != username {
					t.Fatalf("reopened copy lost its own user: %v", err)
				}
			})
		}
	})
	fresh := newTaskTestStore(t)
	if _, err := fresh.Users().GetUser(ctx, testUserID); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("fresh copy inherited a test user: %v", err)
	}
}
