package sqlitestore_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestSessionMFAMigrationAndRestore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	open := func(path string) *sqlitestore.Store {
		t.Helper()
		store, err := sqlitestore.New(ctx, sqlitestore.Config{
			Path: path, BackupDirectory: filepath.Join(dir, "backups"),
			RestoreWorkspace: filepath.Join(dir, "restore"),
		})
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	path := filepath.Join(dir, "data", "controlplane.sqlite")
	store := open(path)
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	files := fstest.MapFS{}
	for _, migration := range full.Migrations() {
		if migration.Version <= 39 {
			files["old/"+filepath.Base(migration.Source)] = &fstest.MapFile{Data: []byte(migration.Statements)}
		}
	}
	old, err := migrate.Load(files, "old")
	if err != nil {
		t.Fatalf("load old history: %v", err)
	}
	if _, err := old.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply old history: %v", err)
	}
	user := seedUser(t, store, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "session-history")
	at := time.Date(2026, 2, 3, 4, 5, 6, 123456789, time.UTC)
	instance := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	origin := "https://sessions.test"
	_, err = store.Database().Writer().ExecContext(ctx, `INSERT INTO sessions
		(id, user_id, token_hash, csrf_secret, created_at, last_seen_at, mfa_at,
		 idle_expires_at, absolute_expires_at, bound_origin, instance_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"legacy", user, strings.Repeat("a", 64), strings.Repeat("x", 32),
		at.Format(time.RFC3339Nano), at.Format(time.RFC3339Nano), at.Format(time.RFC3339Nano),
		at.Add(time.Hour).Format(time.RFC3339Nano), at.Add(2*time.Hour).Format(time.RFC3339Nano), origin, instance)
	if err != nil {
		t.Fatalf("create legacy session: %v", err)
	}
	hash := strings.Repeat("c", 64)
	_, err = store.Database().Writer().ExecContext(ctx, `INSERT INTO mfa_challenges
		(id, token_hash, user_id, purpose, created_at, expires_at, bound_origin)
		VALUES ('legacy-pending', ?, ?, 'login', ?, ?, ?)`,
		hash, user, at.Format(time.RFC3339Nano), at.Add(time.Hour).Format(time.RFC3339Nano), origin)
	if err != nil {
		t.Fatal(err)
	}
	upgrade, err := store.Migrate(ctx)
	if err != nil || upgrade.From != 39 || upgrade.To < 41 || upgrade.BackupPath == "" {
		t.Fatalf("expected backed-up upgrade from v39, got %+v: %v", upgrade, err)
	}
	row := persistence.SessionRecord{
		ID: "local", UserID: user, TokenHash: strings.Repeat("b", 64), CSRFSecret: strings.Repeat("y", 32),
		CreatedAt: at, LastSeenAt: at, MFAAt: at, MFAMethod: "unsupported",
		IdleExpiresAt: at.Add(time.Hour), AbsoluteExpiresAt: at.Add(2 * time.Hour),
		BoundOrigin: origin, InstanceID: instance,
	}
	if err := store.Auth().InsertSession(ctx, row); !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("invalid method was not rejected: %v", err)
	}
	row.MFAMethod = domain.MFAMethodRecoveryCode
	if err := store.Auth().InsertSession(ctx, row); err != nil {
		t.Fatalf("insert local session: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx, "UPDATE sessions SET mfa_method = 'unsupported' WHERE id = 'local'"); err == nil {
		t.Fatal("database accepted an unknown method")
	}
	check := func(db *sqlitestore.Store, id string, method domain.MFAMethod) {
		t.Helper()
		challenge, err := db.Auth().GetMFAChallengeByHash(ctx, hash)
		if err != nil || challenge.OIDCIdentityID != "" || !challenge.ExpiresAt.Equal(challenge.CreatedAt) {
			t.Fatalf("legacy challenge retained a usable interval: %v", err)
		}
		got, err := db.Auth().GetSessionByID(ctx, id)
		if err != nil || got.UserID != user || got.MFAMethod != method || !got.MFAAt.Equal(at) {
			t.Fatalf("session %s: method %q at %v: %v", id, got.MFAMethod, got.MFAAt, err)
		}
	}
	check(store, "legacy", "")
	check(store, "local", row.MFAMethod)
	if err := store.Close(); err != nil {
		t.Fatalf("close after migration: %v", err)
	}
	reopened := open(path)
	check(reopened, "legacy", "")
	check(reopened, "local", row.MFAMethod)
	backup, err := reopened.Backup(ctx, persistence.BackupRequest{Destination: filepath.Join(dir, "current.sqlite")})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	for _, snapshot := range []string{upgrade.BackupPath, backup.Path} {
		workspace := t.TempDir()
		verified, err := reopened.VerifyRestore(ctx, persistence.RestoreRequest{
			BackupPath: snapshot, Workspace: workspace, ApplyMigrations: true,
		})
		if err != nil || verified.Migrated != (snapshot == upgrade.BackupPath) {
			t.Fatalf("restore migration flag = %v: %v", verified.Migrated, err)
		}
		restored := open(filepath.Join(workspace, "restored.sqlite"))
		check(restored, "legacy", "")
		if snapshot == backup.Path {
			check(restored, "local", row.MFAMethod)
		}
	}
}
