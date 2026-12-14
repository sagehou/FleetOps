package composeconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
)

const safeComposeYAML = `services:
  web:
    image: nginx:1.27
    ports:
      - "8080:80"
    environment:
      DB_PASSWORD:
      DEBUG:
    env_file:
      - .env
    deploy:
      resources:
        limits:
          cpus: "1"
          memory: 512M
    volumes:
      - ./data:/var/www:ro
      - uploads:/uploads
    working_dir: /srv/app
  db:
    image: postgres:16
    volumes:
      - dbdata:/var/lib/postgresql/data
`

const sensitiveComposeYAML = `services:
  web:
    image: nginx:1.27
    environment:
      DB_PASSWORD: super-secret-value
      SECRET_KEY: "-----BEGIN OPENSSH PRIVATE KEY-----PRIVATE_KEY_BODY_SENTINEL"
    env_file:
      - .env
    volumes:
      - ./data:/var/www
`

var testNow = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func composeContainer(dir, configPath, service, name, image, digest string) adapters.ContainerState {
	return adapters.ContainerState{
		ID:                 "container-" + service,
		Name:               name,
		Image:              image,
		ImageDigest:        digest,
		ComposeProject:     "shop",
		ComposeService:     service,
		ComposeWorkingDir:  dir,
		ComposeConfigFiles: []string{configPath},
	}
}

func safeContainers(dir, configPath string) []adapters.ContainerState {
	return []adapters.ContainerState{
		composeContainer(dir, configPath, "web", "shop-web-1", "nginx:1.27", "sha256:1111111111111111111111111111111111111111111111111111111111111111"),
		composeContainer(dir, configPath, "db", "shop-db-1", "postgres:16", "sha256:2222222222222222222222222222222222222222222222222222222222222222"),
	}
}

func newTestCollector(t *testing.T, containers func(context.Context) ([]adapters.ContainerState, error),
	logger *slog.Logger) *Collector {
	t.Helper()
	collector, err := NewCollector(CollectorConfig{
		NodeID:     domain.NodeID("22222222-2222-4222-8222-222222222222"),
		Projects:   []string{"shop"},
		Containers: containers,
		Now:        func() time.Time { return testNow },
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	return collector
}

func collectSafe(t *testing.T) Snapshot {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "compose.yaml")
	writeFile(t, configPath, safeComposeYAML)
	containers := safeContainers(dir, configPath)
	collector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return containers, nil
	}, nil)
	snapshot, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect safe project: %v", err)
	}
	return snapshot
}

func findService(t *testing.T, snapshot Snapshot, name string) Service {
	t.Helper()
	for _, service := range snapshot.Services {
		if service.Name == name {
			return service
		}
	}
	t.Fatalf("service %q not found", name)
	return Service{}
}

func TestSnapshotCapturesControlledFieldsAndFingerprint(t *testing.T) {
	snapshot := collectSafe(t)
	if snapshot.Version != SnapshotVersion {
		t.Fatalf("version = %q", snapshot.Version)
	}
	if snapshot.Project != "shop" || snapshot.NodeID == "" || snapshot.WorkingDir == "" {
		t.Fatalf("snapshot identity is incomplete: %+v", snapshot.Meta())
	}
	if !snapshot.Complete {
		t.Fatalf("safe snapshot is incomplete")
	}
	if !strings.HasPrefix(snapshot.Digest, "sha256:") {
		t.Fatalf("snapshot digest = %q", snapshot.Digest)
	}
	if err := Verify(snapshot); err != nil {
		t.Fatalf("verify snapshot: %v", err)
	}
	if len(snapshot.Files) != 1 || snapshot.Files[0].Path != "compose.yaml" ||
		!snapshot.Files[0].ContentRetained || !strings.HasPrefix(snapshot.Files[0].SHA256, "sha256:") {
		t.Fatalf("source file metadata = %+v", snapshot.Files)
	}
	if len(snapshot.EnvFiles) != 1 || snapshot.EnvFiles[0] != ".env" {
		t.Fatalf("env-file references = %v", snapshot.EnvFiles)
	}
	web := findService(t, snapshot, "web")
	if web.Image != "nginx:1.27" || web.WorkingDir != "/srv/app" || web.Replicas != 1 {
		t.Fatalf("web scalar fields = %+v", web)
	}
	if web.ImageDigest == "" {
		t.Fatalf("web image digest is empty")
	}
	if len(web.Ports) != 1 || web.Ports[0] != "8080:80" {
		t.Fatalf("web ports = %v", web.Ports)
	}
	if len(web.EnvNames) != 2 || web.EnvNames[0] != "DB_PASSWORD" || web.EnvNames[1] != "DEBUG" {
		t.Fatalf("web environment names = %v", web.EnvNames)
	}
	if web.Limits.CPUs != "1" || web.Limits.Memory != "512M" {
		t.Fatalf("web limits = %+v", web.Limits)
	}
	if len(web.Mounts) != 2 {
		t.Fatalf("web mounts = %+v", web.Mounts)
	}
	var bind, volume Mount
	for _, mount := range web.Mounts {
		switch mount.Type {
		case "bind":
			bind = mount
		case "volume":
			volume = mount
		}
	}
	if bind.Target != "/var/www" || !bind.ReadOnly {
		t.Fatalf("bind mount = %+v", bind)
	}
	if volume.Name != "uploads" || volume.Target != "/uploads" {
		t.Fatalf("volume mount = %+v", volume)
	}
	if !containsString(web.Declared, "image") || !containsString(web.Declared, "deploy.resources.limits.cpus") {
		t.Fatalf("web declared keys = %v", web.Declared)
	}
	if !strings.HasPrefix(web.Fingerprint.Digest, "sha256:") {
		t.Fatalf("web fingerprint digest = %q", web.Fingerprint.Digest)
	}
}

func TestSnapshotDigestIsReproducible(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "compose.yaml")
	writeFile(t, configPath, safeComposeYAML)
	containers := safeContainers(dir, configPath)
	first := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return containers, nil
	}, nil)
	one, err := first.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("first collect: %v", err)
	}
	reordered := []adapters.ContainerState{containers[1], containers[0]}
	second := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return reordered, nil
	}, nil)
	two, err := second.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("second collect: %v", err)
	}
	two.CapturedAt = one.CapturedAt
	if one.Digest != two.Digest {
		t.Fatalf("digest changed with observation time or container order: %q vs %q", one.Digest, two.Digest)
	}
	writeFile(t, configPath, strings.Replace(safeComposeYAML, "nginx:1.27", "nginx:1.28", 1))
	changed, err := second.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("changed collect: %v", err)
	}
	if changed.Digest == one.Digest {
		t.Fatalf("image change did not change the digest")
	}
}

func TestSensitiveValuesAndFilesNeverReachASnapshot(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "compose.yaml")
	writeFile(t, configPath, sensitiveComposeYAML)
	writeFile(t, filepath.Join(dir, ".env"), "ENV_SENTINEL=env-only-value\n")
	writeFile(t, filepath.Join(dir, "data", "business.txt"), "MOUNT_SENTINEL=mount-only-value\n")
	containers := []adapters.ContainerState{
		composeContainer(dir, configPath, "web", "shop-web-1", "nginx:1.27", "sha256:1111111111111111111111111111111111111111111111111111111111111111"),
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	collector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return containers, nil
	}, logger)
	snapshot, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect sensitive project: %v", err)
	}
	if snapshot.Complete {
		t.Fatalf("a snapshot with an inline environment value must be incomplete")
	}
	if len(snapshot.Files) != 1 || !snapshot.Files[0].Sensitive || snapshot.Files[0].ContentRetained {
		t.Fatalf("sensitive file metadata = %+v", snapshot.Files)
	}
	if len(snapshot.Files[0].Content) != 0 {
		t.Fatalf("sensitive file body was retained")
	}
	safe, err := SafeJSON(snapshot)
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	for _, secret := range []string{
		"super-secret-value",
		"PRIVATE_KEY_BODY_SENTINEL",
		"ENV_SENTINEL",
		"env-only-value",
		"MOUNT_SENTINEL",
		"mount-only-value",
	} {
		if bytes.Contains(safe, []byte(secret)) {
			t.Errorf("snapshot contains forbidden value %q", secret)
		}
		if strings.Contains(logs.String(), secret) {
			t.Errorf("log contains forbidden value %q", secret)
		}
	}
	// The names remain explainable: the environment key is configuration; its value is not.
	if !bytes.Contains(safe, []byte("DB_PASSWORD")) {
		t.Errorf("snapshot lost the environment variable name")
	}
	if !bytes.Contains(safe, []byte(".env")) {
		t.Errorf("snapshot lost the env-file reference name")
	}
	if len(snapshot.Services) == 0 {
		t.Fatalf("snapshot should report its services")
	}
}

func TestParserDistinguishesDeclaredFromCollected(t *testing.T) {
	content := []byte(`services:
  web:
    image:
    build: .
    working_dir: /srv/app
`)
	parsed, err := parseCompose(content)
	if err != nil {
		t.Fatalf("parse compose: %v", err)
	}
	service, found := parsed.Services["web"]
	if !found {
		t.Fatalf("web service not parsed")
	}
	if service.Image != "" {
		t.Fatalf("declared empty image became %q", service.Image)
	}
	if !containsString(service.Declared, "image") {
		t.Fatalf("declared image key is missing: %v", service.Declared)
	}
	if !containsString(service.Uncollected, "build") {
		t.Fatalf("build should be reported as declared but uncollected: %v", service.Uncollected)
	}
	if containsString(service.Declared, "context") {
		t.Fatalf("an uncollected subtree was traversed: %v", service.Declared)
	}
}

func TestPrivateKeyFileIsMetadataOnly(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "compose.yaml")
	writeFile(t, configPath, sensitiveComposeYAML)
	containers := []adapters.ContainerState{
		composeContainer(dir, configPath, "web", "shop-web-1", "nginx:1.27", "sha256:1111111111111111111111111111111111111111111111111111111111111111"),
	}
	collector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return containers, nil
	}, nil)
	snapshot, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	file := snapshot.Files[0]
	if !file.Sensitive || file.ContentRetained || len(file.Content) != 0 {
		t.Fatalf("private-key file metadata = %+v", file)
	}
	if file.SHA256 == "" {
		t.Fatalf("private-key file should still be fingerprinted")
	}
	if err := Restorable(snapshot); err == nil {
		t.Fatalf("a metadata-only snapshot must not be restorable")
	}
}

func TestSnapshotJSONHasNoFileBody(t *testing.T) {
	snapshot := collectSafe(t)
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	body := snapshot.Files[0].Content
	if len(body) == 0 {
		t.Fatalf("safe snapshot did not retain content for the local store")
	}
	if bytes.Contains(raw, body) {
		t.Fatalf("JSON encoding contains the Compose file body")
	}
	sum := sha256.Sum256(body)
	if !strings.Contains(snapshot.Files[0].SHA256, hex.EncodeToString(sum[:])) {
		t.Fatalf("file hash does not cover the body")
	}
}
