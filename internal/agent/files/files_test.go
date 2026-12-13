package files_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/files"
	"github.com/sagehou/FleetOps/internal/drift"
)

func collect(t *testing.T, collector *files.Collector) drift.Observation {
	t.Helper()
	return collector.Collect(context.Background())
}

func item(t *testing.T, observation drift.Observation, path string) drift.Fingerprint {
	t.Helper()
	for _, fingerprint := range observation.Items {
		if fingerprint.Key == path {
			return fingerprint
		}
	}
	t.Fatalf("no fingerprint for %s in %+v", path, observation.Items)
	return drift.Fingerprint{}
}

func TestFileFingerprintReportsMetadataAndStableHash(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(path, []byte("listen 8080;\n"), 0o640); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	collector, err := files.New(files.Config{
		Registrations: []files.Registration{{Path: path}},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	first := collect(t, collector)
	if !first.Complete {
		t.Fatalf("observation = %+v, want complete", first)
	}
	fingerprint := item(t, first, path)
	for _, name := range []string{"path", "sha256", "size", "mtime", "uid", "gid", "mode"} {
		if _, found := fingerprint.Fields[name]; !found {
			t.Errorf("fingerprint is missing field %q", name)
		}
	}
	if len(fingerprint.Fields["sha256"].Value) != 64 {
		t.Errorf("sha256 = %q, want 64 hex characters", fingerprint.Fields["sha256"].Value)
	}
	if fingerprint.Sensitive {
		t.Error("a plain configuration file was classified sensitive")
	}

	// A second collection of an unchanged file must produce the same digest. The collector reads
	// the file's own mtime, not the wall clock, so this is stable.
	second := item(t, collect(t, collector), path)
	if fingerprint.Digest != second.Digest {
		t.Fatalf("unchanged file digest moved: %s != %s", fingerprint.Digest, second.Digest)
	}
}

func TestSensitiveFileIsHashedButItsContentIsNeverKept(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	const secret = "{{SECRET_5a9c2f81}}"
	if err := os.WriteFile(path, []byte("DB_PASSWORD="+secret+"\n"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	collector, err := files.New(files.Config{
		Registrations: []files.Registration{{Path: path, AllowContent: true}},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	fingerprint := item(t, collect(t, collector), path)
	if !fingerprint.Sensitive {
		t.Fatal("a .env file was not classified sensitive")
	}
	if fingerprint.Content != nil || fingerprint.ContentDiffAllowed {
		t.Fatal("a sensitive file kept content for a diff")
	}
	encoded, err := json.Marshal(fingerprint)
	if err != nil {
		t.Fatalf("marshal fingerprint: %v", err)
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatal("the sensitive file's value appears in its fingerprint")
	}
	if fingerprint.Fields["sha256"].Value == "" {
		t.Error("a sensitive file must still produce a hash")
	}
}

func TestCredentialTableFilesAreHashedButNeverDiffed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		content string
		secret  string
	}{
		{
			name:    "shadow-",
			content: "root:$6$rounds=656000$abcdefghijklmnop$0123456789abcdef:19000:0:99999:7:::\n",
			secret:  "$6$rounds=656000$abcdefghijklmnop$0123456789abcdef",
		},
		{
			name:    "passwd-",
			content: "alice:hunter2:1000:1000:Alice:/home/alice:/bin/sh\n",
			secret:  "hunter2",
		},
		{
			name:    "gshadow-",
			content: "root:!::\n",
			secret:  "!::",
		},
		{
			name:    "password.txt",
			content: "alice:hunter2\n",
			secret:  "hunter2",
		},
		{
			name:    "ssh_host_ed25519_key",
			content: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n",
			secret:  "OPENSSH PRIVATE KEY",
		},
		{
			name:    "ssh_host_rsa_key.pub",
			content: "ssh-rsa AAAApublic\n",
			secret:  "AAAApublic",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), testCase.name)
			if err := os.WriteFile(path, []byte(testCase.content), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			collector, err := files.New(files.Config{
				Registrations: []files.Registration{{Path: path, AllowContent: true}},
			})
			if err != nil {
				t.Fatalf("build collector: %v", err)
			}
			fingerprint := item(t, collect(t, collector), path)
			if !fingerprint.Sensitive {
				t.Fatalf("%s was not classified sensitive", testCase.name)
			}
			if fingerprint.Content != nil || fingerprint.ContentDiffAllowed {
				t.Fatalf("%s kept content for a diff", testCase.name)
			}
			if got := fingerprint.Fields["content_diff"].Value; got != "false" {
				t.Errorf("%s content_diff = %q, want false", testCase.name, got)
			}
			if len(fingerprint.Fields["sha256"].Value) != 64 {
				t.Errorf("%s sha256 = %q, want 64 hex characters", testCase.name, fingerprint.Fields["sha256"].Value)
			}
			encoded, err := json.Marshal(fingerprint)
			if err != nil {
				t.Fatalf("marshal fingerprint: %v", err)
			}
			if strings.Contains(string(encoded), testCase.secret) {
				t.Fatalf("%s content appears in its fingerprint: %s", testCase.name, encoded)
			}
		})
	}
}

func TestKnownCredentialTablePathsAreSensitive(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/etc/passwd",
		"/etc/passwd-",
		"/etc/shadow",
		"/etc/shadow-",
		"/etc/gshadow",
		"/etc/gshadow-",
		"/etc/security/opasswd",
		"/etc/ssh/ssh_host_ed25519_key",
	} {
		if !files.IsSensitivePath(path) {
			t.Errorf("%s was not classified sensitive", path)
		}
	}
}

func TestRegisteredSymlinkIsRefusedAndDoesNotLookDeleted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "target.conf")
	if err := os.WriteFile(target, []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	collector, err := files.New(files.Config{
		Registrations: []files.Registration{{Path: link}},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	observation := collect(t, collector)
	if !observation.Complete {
		t.Fatal("a refused symlink marked the whole observation incomplete")
	}
	if len(observation.Items) != 0 {
		t.Fatalf("a symlink produced a fingerprint: %+v", observation.Items)
	}
	if len(observation.FailedKeys) != 1 || observation.FailedKeys[0] != link {
		t.Fatalf("failed keys = %v, want the refused symlink", observation.FailedKeys)
	}
}

func TestRegistrationRejectsTraversalAndRelativePaths(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"../etc/passwd", "etc/passwd", "/etc/../shadow", " "} {
		if _, err := files.ParseRegistrations([]string{raw}, nil); err == nil {
			t.Errorf("registration %q was accepted", raw)
		}
	}
	if _, err := files.ParseRegistrations([]string{"/etc/hosts"}, []string{"/etc/passwd"}); err == nil {
		t.Error("a content path outside the registration was accepted")
	}
	registered, err := files.ParseRegistrations([]string{"/etc/hosts", "/etc/hosts"},
		[]string{"/etc/hosts"})
	if err != nil {
		t.Fatalf("parse registrations: %v", err)
	}
	if len(registered) != 1 || !registered[0].AllowContent {
		t.Fatalf("registrations = %+v, want one content-enabled path", registered)
	}
}

func TestLargeFileIsMetadataOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "large.bin")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 64)), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	collector, err := files.New(files.Config{
		Registrations:   []files.Registration{{Path: path, AllowContent: true}},
		MaxHashBytes:    16,
		MaxContentBytes: 8,
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	fingerprint := item(t, collect(t, collector), path)
	if fingerprint.Fields["hash_skipped"].Value != "true" {
		t.Errorf("hash_skipped = %q, want true", fingerprint.Fields["hash_skipped"].Value)
	}
	if fingerprint.Fields["sha256"].Value != "" {
		t.Error("a partial hash was reported for an oversized file")
	}
	if fingerprint.Content != nil {
		t.Error("an oversized file kept content")
	}
}

func TestBinaryFileDoesNotProduceAContentDiff(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "blob.conf")
	if err := os.WriteFile(path, []byte("text\x00binary"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	collector, err := files.New(files.Config{
		Registrations: []files.Registration{{Path: path, AllowContent: true}},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	fingerprint := item(t, collect(t, collector), path)
	if fingerprint.Content != nil || fingerprint.ContentDiffAllowed {
		t.Fatal("binary content was kept for a diff")
	}
	if fingerprint.Fields["content_diff"].Value != "false" {
		t.Errorf("content_diff = %q, want false", fingerprint.Fields["content_diff"].Value)
	}
}

func TestCollectorReportsAMissingFileByOmission(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "missing.conf")
	collector, err := files.New(files.Config{
		Registrations: []files.Registration{{Path: path}},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	observation := collect(t, collector)
	if !observation.Complete || len(observation.Items) != 0 || len(observation.FailedKeys) != 0 {
		t.Fatalf("observation = %+v, want a complete observation with no item", observation)
	}
}
