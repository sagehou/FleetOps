package composeconfig

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

func TestDiffClassifiesAddedRemovedAndModified(t *testing.T) {
	dir := t.TempDir()
	configPath := dir + "/compose.yaml"
	writeFile(t, configPath, safeComposeYAML)
	fromCollector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return safeContainers(dir, configPath), nil
	}, nil)
	from, err := fromCollector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect source: %v", err)
	}
	changed := `services:
  web:
    image: nginx:1.28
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
  cache:
    image: redis:7
`
	writeFile(t, configPath, changed)
	toCollector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return []adapters.ContainerState{
			composeContainer(dir, configPath, "web", "shop-web-1", "nginx:1.28", ""),
			composeContainer(dir, configPath, "cache", "shop-cache-1", "redis:7", ""),
		}, nil
	}, nil)
	to, err := toCollector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect target: %v", err)
	}
	diff, changedFlag, err := CompareSnapshots(&from, &to)
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if !changedFlag {
		t.Fatalf("changed snapshots produced no diff")
	}
	changes := make(map[string]string, len(diff.Services))
	for _, change := range diff.Services {
		changes[change.Service] = string(change.Change)
	}
	if changes["web"] != "modified" {
		t.Errorf("web change = %q, want modified", changes["web"])
	}
	if changes["db"] != "removed" {
		t.Errorf("db change = %q, want removed", changes["db"])
	}
	if changes["cache"] != "added" {
		t.Errorf("cache change = %q, want added", changes["cache"])
	}
	if !strings.HasPrefix(diff.Digest, "sha256:") {
		t.Fatalf("diff digest = %q", diff.Digest)
	}
}

func TestDiffIsReproducibleAndRedacted(t *testing.T) {
	dir := t.TempDir()
	configPath := dir + "/compose.yaml"
	writeFile(t, configPath, sensitiveComposeYAML)
	collector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return []adapters.ContainerState{
			composeContainer(dir, configPath, "web", "shop-web-1", "nginx:1.27", ""),
		}, nil
	}, nil)
	from, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect source: %v", err)
	}
	writeFile(t, configPath, strings.Replace(sensitiveComposeYAML, "nginx:1.27", "nginx:1.28", 1))
	to, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect target: %v", err)
	}
	one, changed, err := CompareSnapshots(&from, &to)
	if err != nil || !changed {
		t.Fatalf("first compare: changed=%v err=%v", changed, err)
	}
	two, changed, err := CompareSnapshots(&from, &to)
	if err != nil || !changed {
		t.Fatalf("second compare: changed=%v err=%v", changed, err)
	}
	if one.Digest != two.Digest {
		t.Fatalf("diff digest is not reproducible: %q vs %q", one.Digest, two.Digest)
	}
	raw, err := one.SafeJSON()
	if err != nil {
		t.Fatalf("encode diff: %v", err)
	}
	for _, secret := range []string{"super-secret-value", "PRIVATE_KEY_BODY_SENTINEL"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("diff contains forbidden value %q", secret)
		}
	}
	if !bytes.Contains(raw, []byte("web")) {
		t.Errorf("diff does not explain the changed service")
	}
}

func TestDiffIgnoresCaptureTime(t *testing.T) {
	dir := t.TempDir()
	configPath := dir + "/compose.yaml"
	writeFile(t, configPath, safeComposeYAML)
	collector := newTestCollector(t, func(context.Context) ([]adapters.ContainerState, error) {
		return safeContainers(dir, configPath), nil
	}, nil)
	one, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect one: %v", err)
	}
	two, err := collector.CollectProject(context.Background(), "shop")
	if err != nil {
		t.Fatalf("collect two: %v", err)
	}
	two.CapturedAt = one.CapturedAt.Add(7 * time.Hour)
	if _, changed, err := CompareSnapshots(&one, &two); err != nil || changed {
		t.Fatalf("capture time produced a diff: changed=%v err=%v", changed, err)
	}
}
