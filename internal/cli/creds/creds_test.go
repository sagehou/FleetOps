package creds_test

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/cli/creds"
)

// sampleToken is a synthetic value. It is deliberately distinctive so a leak assertion can
// search for it without matching unrelated text.
const sampleToken = "synthetic-token-for-tests"

func newStore(t *testing.T) (creds.Store, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.json")

	return creds.NewStore(path), path
}

func TestSaveThenLoadRoundTrips(t *testing.T) {
	t.Parallel()

	store, path := newStore(t)
	credential := creds.Credential{
		Method:    creds.MethodSession,
		Server:    "https://fleetops.example.com",
		Token:     creds.Secret(sampleToken),
		CSRFToken: creds.Secret("synthetic-csrf-token"),
		CreatedAt: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
	}
	if err := store.Save(credential); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Token.Reveal() != sampleToken || loaded.CSRFToken.Reveal() != "synthetic-csrf-token" {
		t.Errorf("session credential round-trip failed")
	}
	if loaded.Method != creds.MethodSession {
		t.Errorf("method = %q", loaded.Method)
	}
	if loaded.Version != 1 {
		t.Errorf("version = %d, want 1", loaded.Version)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %#o, want 0600", info.Mode().Perm())
	}
}

func TestSaveCreatesPrivateDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	nested := filepath.Join(dir, "deep", "fleetops")
	store := creds.NewStore(filepath.Join(nested, "credentials.json"))

	if err := store.Save(creds.Credential{Method: creds.MethodSession, Token: creds.Secret(sampleToken)}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(nested)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %#o, want 0700", info.Mode().Perm())
	}
}

// A credential file readable by another user must be refused, not silently used.
func TestLoadRejectsReadableByOthersFile(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not meaningful on Windows")
	}

	store, path := newStore(t)
	if err := store.Save(creds.Credential{Method: creds.MethodSession, Token: creds.Secret(sampleToken)}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	_, err := store.Load()
	if !errors.Is(err, creds.ErrInsecurePermissions) {
		t.Fatalf("error = %v, want ErrInsecurePermissions", err)
	}
	// The failure must not quote the token while explaining the permission problem.
	if strings.Contains(err.Error(), sampleToken) {
		t.Error("the permission error must not contain the credential")
	}
}

func TestLoadReportsMissingFile(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)

	if _, err := store.Load(); !errors.Is(err, creds.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

func TestLoadRejectsDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := creds.NewStore(dir)

	if _, err := store.Load(); err == nil {
		t.Fatal("expected an error when the credential path is a directory")
	}
}

func TestLoadRejectsCorruptFile(t *testing.T) {
	t.Parallel()

	store, path := newStore(t)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := store.Load(); err == nil {
		t.Fatal("expected an error for a corrupt credential file")
	}
}

func TestLoadRejectsFutureSchemaVersion(t *testing.T) {
	t.Parallel()

	store, path := newStore(t)
	payload := `{"version":99,"method":"opaque_bearer","token":"x","created_at":"2026-12-12T00:00:00Z"}`
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := store.Load(); err == nil {
		t.Fatal("expected an error for an unsupported schema version")
	}
}

func TestSaveRejectsEmptyToken(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)

	if err := store.Save(creds.Credential{Method: creds.MethodSession}); err == nil {
		t.Fatal("expected an error when storing an empty credential")
	}
}

// An interrupted write must never truncate a working credential.
func TestSaveReplacesAtomically(t *testing.T) {
	t.Parallel()

	store, path := newStore(t)
	if err := store.Save(creds.Credential{Method: creds.MethodSession, Token: creds.Secret("first")}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Save(creds.Credential{Method: creds.MethodSession, Token: creds.Secret("second")}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Token.Reveal() != "second" {
		t.Errorf("token = %q, want the newer value", loaded.Token.Reveal())
	}

	// No temporary files may survive a successful save.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".credentials-") {
			t.Errorf("temporary file %q survived a successful save", entry.Name())
		}
	}
}

func TestDeleteIsIdempotent(t *testing.T) {
	t.Parallel()

	store, _ := newStore(t)
	if err := store.Delete(); err != nil {
		t.Fatalf("Delete on a missing file: %v", err)
	}
	if err := store.Save(creds.Credential{Method: creds.MethodSession, Token: creds.Secret(sampleToken)}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := store.Delete(); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, creds.ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound after delete", err)
	}
}

// The credential must not leak through any formatting path a log line might use.
func TestSecretRedactsEveryFormat(t *testing.T) {
	t.Parallel()

	secret := creds.Secret(sampleToken)
	formats := []string{"%v", "%s", "%q", "%x", "%X", "%+v", "%#v"}
	for _, format := range formats {
		rendered := fmtSprintf(format, secret)
		if strings.Contains(rendered, sampleToken) {
			t.Errorf("format %q leaked the secret: %s", format, rendered)
		}
	}
}

func fmtSprintf(format string, value any) string {
	return fmt.Sprintf(format, value)
}

func TestSecretRedactsStructuredLogging(t *testing.T) {
	t.Parallel()

	var builder strings.Builder
	logger := slog.New(slog.NewJSONHandler(&builder, nil))
	logger.Info("login", slog.Any("credential", creds.Secret(sampleToken)))
	logger.Info("login attr", slog.String("value", creds.Secret(sampleToken).String()))

	if strings.Contains(builder.String(), sampleToken) {
		t.Fatalf("structured log leaked the secret: %s", builder.String())
	}
	if !strings.Contains(builder.String(), "redacted") {
		t.Errorf("log output does not show the redaction marker: %s", builder.String())
	}
}

func TestCredentialFormattingHidesTokenButFileIsUsable(t *testing.T) {
	t.Parallel()

	// Saving uses JSON, so the on-disk form must contain the value; that is why the value is
	// never rendered through the credential document itself.
	store, path := newStore(t)
	if err := store.Save(creds.Credential{Method: creds.MethodSession, Token: creds.Secret(sampleToken)}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(onDisk), sampleToken) {
		t.Error("the saved file must contain the credential in order to be usable")
	}
	// A rendered Credential must still hide the value, because it is what an error message or
	// a debug print would show.
	rendered := fmtSprintf("%+v", creds.Credential{Method: creds.MethodSession, Token: creds.Secret(sampleToken)})
	if strings.Contains(rendered, sampleToken) {
		t.Errorf("Credential formatting leaked the secret: %s", rendered)
	}
}

func TestLegacyBearerCredentialIsRefused(t *testing.T) {
	t.Parallel()
	store, path := newStore(t)
	if err := os.WriteFile(path, []byte(`{"version":1,"method":"opaque_bearer","server":"https://fleetops.example.com","token":"legacy","created_at":"2026-12-12T08:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("legacy bearer credential was accepted for the session-only CLI")
	}
	if err := store.Save(creds.Credential{Method: "opaque_bearer", Token: "legacy"}); err == nil {
		t.Fatal("unsupported bearer method was stored")
	}
}
