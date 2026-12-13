package credclient_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/credclient"
)

func TestFileStoreProtectsSecrets(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "secrets")
	store, err := credclient.NewFileStore(directory)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	if err := store.Save(context.Background(), "agent-1", "fms_secret-value"); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(filepath.Join(directory, "agent-1"))
	if err != nil {
		t.Fatalf("stat saved secret: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode = %o, want 600", info.Mode().Perm())
	}
	value, err := store.Load(context.Background(), "agent-1")
	if err != nil || value != "fms_secret-value" {
		t.Fatalf("load = %q, %v", value, err)
	}
	if err := os.Chmod(filepath.Join(directory, "agent-1"), 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := store.Load(context.Background(), "agent-1"); err == nil {
		t.Fatal("a world-readable secret file was accepted")
	}
	if err := store.Delete(context.Background(), "agent-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.Load(context.Background(), "agent-1"); !errors.Is(err, credclient.ErrSecretNotFound) {
		t.Fatalf("load after delete = %v, want ErrSecretNotFound", err)
	}
}

func TestFileStoreRejectsTraversalAndSymlinks(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "secrets")
	store, err := credclient.NewFileStore(directory)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	for _, name := range []string{"../escape", "a/b", ".", "..", "name with space"} {
		if err := store.Save(context.Background(), name, "value"); err == nil {
			t.Fatalf("unsafe name %q was accepted", name)
		}
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := store.Load(context.Background(), "link"); err == nil {
		t.Fatal("a symlink was accepted as a secret file")
	}
}

func TestEnvStoreIsReadOnly(t *testing.T) {
	t.Setenv("FLEETOPS_TEST_SECRET_AGENT", "fms_env-value")
	store := credclient.EnvStore{Prefix: "FLEETOPS_TEST_SECRET_"}
	value, err := store.Load(context.Background(), "AGENT")
	if err != nil || value != "fms_env-value" {
		t.Fatalf("load = %q, %v", value, err)
	}
	if err := store.Save(context.Background(), "AGENT", "new"); !errors.Is(err, credclient.ErrStoreReadOnly) {
		t.Fatalf("save error = %v, want ErrStoreReadOnly", err)
	}
	if err := store.Delete(context.Background(), "AGENT"); !errors.Is(err, credclient.ErrStoreReadOnly) {
		t.Fatalf("delete error = %v, want ErrStoreReadOnly", err)
	}
}

func TestMemoryStore(t *testing.T) {
	store := credclient.NewMemoryStore()
	if err := store.Save(context.Background(), "agent", "fms_memory"); err != nil {
		t.Fatalf("save: %v", err)
	}
	value, err := store.Load(context.Background(), "agent")
	if err != nil || value != "fms_memory" {
		t.Fatalf("load = %q, %v", value, err)
	}
	if err := store.Delete(context.Background(), "agent"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.Load(context.Background(), "agent"); !errors.Is(err, credclient.ErrSecretNotFound) {
		t.Fatalf("load after delete = %v, want ErrSecretNotFound", err)
	}
}
