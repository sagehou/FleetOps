package restic_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/backup/restic"
)

func validS3Config() restic.S3Config {
	return restic.S3Config{
		Endpoint:        "https://s3.example.test",
		Bucket:          "fleetops-backups",
		Prefix:          "control-plane",
		Region:          "us-east-1",
		CredentialsFile: "/run/secrets/fleetops-aws",
		Profile:         "default",
	}
}

func TestBackendConfigRejectsMissingRequiredFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		config restic.BackendConfig
	}{
		{name: "missing kind", config: restic.BackendConfig{}},
		{name: "local missing path", config: restic.BackendConfig{Kind: restic.BackendLocal}},
		{name: "s3 missing endpoint", config: restic.BackendConfig{Kind: restic.BackendS3, S3: restic.S3Config{
			Bucket: "b", Region: "r", CredentialsFile: "/run/secrets/aws",
		}}},
		{name: "s3 missing bucket", config: restic.BackendConfig{Kind: restic.BackendS3, S3: restic.S3Config{
			Endpoint: "https://s3.example.test", Region: "r", CredentialsFile: "/run/secrets/aws",
		}}},
		{name: "s3 missing region", config: restic.BackendConfig{Kind: restic.BackendS3, S3: restic.S3Config{
			Endpoint: "https://s3.example.test", Bucket: "b", CredentialsFile: "/run/secrets/aws",
		}}},
		{name: "s3 missing credentials", config: restic.BackendConfig{Kind: restic.BackendS3, S3: restic.S3Config{
			Endpoint: "https://s3.example.test", Bucket: "b", Region: "r",
		}}},
		{name: "ssh missing user", config: restic.BackendConfig{Kind: restic.BackendSSH, SSH: restic.SSHConfig{
			Host: "backup.example.test", Path: "/srv/restic",
		}}},
		{name: "ssh missing host", config: restic.BackendConfig{Kind: restic.BackendSSH, SSH: restic.SSHConfig{
			User: "fleetops", Path: "/srv/restic",
		}}},
		{name: "ssh missing path", config: restic.BackendConfig{Kind: restic.BackendSSH, SSH: restic.SSHConfig{
			User: "fleetops", Host: "backup.example.test",
		}}},
		{name: "ssh relative path", config: restic.BackendConfig{Kind: restic.BackendSSH, SSH: restic.SSHConfig{
			User: "fleetops", Host: "backup.example.test", Path: "srv/restic",
		}}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if _, err := restic.NewBackend(testCase.config); err == nil {
				t.Fatalf("NewBackend(%+v) accepted a missing required field", testCase.config)
			}
		})
	}
}

func TestBackendConfigDoesNotFallBackToLocal(t *testing.T) {
	t.Parallel()

	if _, err := restic.NewBackend(restic.BackendConfig{}); err == nil {
		t.Fatal("an empty backend was accepted; it must never default to a local directory")
	} else if !strings.Contains(err.Error(), "never inferred") {
		t.Fatalf("empty backend error = %q, want it to say the backend is never inferred", err)
	}
	if _, err := restic.NewBackend(restic.BackendConfig{Kind: "gcs"}); err == nil {
		t.Fatal("an unsupported backend was accepted")
	}
	if _, err := restic.NewBackend(restic.BackendConfig{
		Kind:  restic.BackendLocal,
		Local: restic.LocalConfig{Path: "/var/lib/fleetops/restic"},
		S3:    validS3Config(),
	}); err == nil {
		t.Fatal("mixed local/s3 configuration was accepted")
	}
	// The control-plane flag for an S3 profile has a "default" default. A local or SSH backend
	// carries that value through and must not be mistaken for an S3 configuration.
	if _, err := restic.NewBackend(restic.BackendConfig{
		Kind:  restic.BackendLocal,
		Local: restic.LocalConfig{Path: "/var/lib/fleetops/restic"},
		S3:    restic.S3Config{Profile: "default"},
	}); err != nil {
		t.Fatalf("local backend with the S3 profile default was rejected: %v", err)
	}
	if _, err := restic.NewBackend(restic.BackendConfig{
		Kind: restic.BackendSSH,
		SSH:  restic.SSHConfig{User: "fleetops", Host: "backup.example.test", Path: "/srv/restic"},
		S3:   restic.S3Config{Profile: "default"},
	}); err != nil {
		t.Fatalf("ssh backend with the S3 profile default was rejected: %v", err)
	}
}

func TestBackendRepositoryAndEnvironmentExposeNoCredential(t *testing.T) {
	t.Parallel()

	local, err := restic.NewBackend(restic.BackendConfig{
		Kind:  restic.BackendLocal,
		Local: restic.LocalConfig{Path: "/var/lib/fleetops/restic"},
	})
	if err != nil {
		t.Fatalf("local backend: %v", err)
	}
	if local.Repository() != "/var/lib/fleetops/restic" {
		t.Fatalf("local repository = %q", local.Repository())
	}
	if len(local.Environment()) != 0 {
		t.Fatalf("local environment = %v, want none", local.Environment())
	}

	s3, err := restic.NewBackend(restic.BackendConfig{Kind: restic.BackendS3, S3: validS3Config()})
	if err != nil {
		t.Fatalf("s3 backend: %v", err)
	}
	if s3.Repository() != "s3:https://s3.example.test/fleetops-backups/control-plane" {
		t.Fatalf("s3 repository = %q", s3.Repository())
	}
	environment := strings.Join(s3.Environment(), "\n")
	if !strings.Contains(environment, "AWS_SHARED_CREDENTIALS_FILE=/run/secrets/fleetops-aws") {
		t.Fatalf("s3 environment does not point at the credentials file: %v", s3.Environment())
	}
	if strings.Contains(environment, "AWS_ACCESS_KEY_ID=") || strings.Contains(environment, "AWS_SECRET_ACCESS_KEY=") {
		t.Fatalf("s3 environment contains a credential value: %v", s3.Environment())
	}
	if strings.Contains(s3.Describe(), "AKIA") || strings.Contains(s3.Describe(), "secret") {
		t.Fatalf("s3 description leaked a credential: %q", s3.Describe())
	}

	ssh, err := restic.NewBackend(restic.BackendConfig{Kind: restic.BackendSSH, SSH: restic.SSHConfig{
		User: "fleetops", Host: "backup.example.test", Path: "/srv/restic", Port: 2222,
	}})
	if err != nil {
		t.Fatalf("ssh backend: %v", err)
	}
	if ssh.Repository() != "sftp:fleetops@backup.example.test:/srv/restic" {
		t.Fatalf("ssh repository = %q", ssh.Repository())
	}
	if strings.Join(ssh.Options(), ",") != "sftp.port=2222" {
		t.Fatalf("ssh options = %v", ssh.Options())
	}
	if len(ssh.Environment()) != 0 {
		t.Fatalf("ssh environment = %v, want none", ssh.Environment())
	}
}

func TestBackendRejectsInsecureNonLoopbackS3(t *testing.T) {
	t.Parallel()

	config := restic.BackendConfig{Kind: restic.BackendS3, S3: validS3Config()}
	config.S3.Endpoint = "http://s3.example.test"
	if _, err := restic.NewBackend(config); err == nil {
		t.Fatal("plain http to a non-loopback endpoint was accepted")
	}
	config.S3.Endpoint = "http://127.0.0.1:9000"
	config.S3.AllowInsecureHTTP = true
	if _, err := restic.NewBackend(config); err != nil {
		t.Fatalf("loopback http endpoint was rejected: %v", err)
	}
}
