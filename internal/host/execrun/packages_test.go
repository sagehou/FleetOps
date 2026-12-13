package execrun

import (
	"context"
	"errors"
	"strings"
	"testing"

	packageadapter "github.com/sagehou/FleetOps/internal/host/packages"
)

func TestPackageRunnerRejectsAProgramOutsideTheAllowlist(t *testing.T) {
	t.Parallel()

	runner := &PackageRunner{binaries: map[string]string{
		"apt-get": DefaultAptGet, "dnf": DefaultDNF, "rpm": DefaultRPM,
	}}
	_, err := runner.Run(context.Background(), []string{"sh", "-c", "id"})
	var runErr *packageadapter.RunError
	if !errors.As(err, &runErr) || runErr.Kind != packageadapter.FailureExit {
		t.Fatalf("error = %v, want a policy refusal", err)
	}
	if !strings.Contains(runErr.Detail, "allowlist") {
		t.Errorf("detail = %q", runErr.Detail)
	}
}

func TestPackageRunnerRejectsNULInAnArgument(t *testing.T) {
	t.Parallel()

	runner := &PackageRunner{binaries: map[string]string{
		"apt-get": DefaultAptGet, "dnf": DefaultDNF, "rpm": DefaultRPM,
	}}
	_, err := runner.Run(context.Background(), []string{"apt-get", "--simulate\x00"})
	var runErr *packageadapter.RunError
	if !errors.As(err, &runErr) || !strings.Contains(runErr.Detail, "NUL") {
		t.Fatalf("error = %v, want a NUL refusal", err)
	}
}

func TestClassifyPackageStderrSeparatesHostConditions(t *testing.T) {
	t.Parallel()

	cases := map[string]packageadapter.FailureKind{
		"E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1":  packageadapter.FailureLocked,
		"E: Unable to acquire the dpkg frontend lock":                                 packageadapter.FailureLocked,
		"E: Could not open lock file - open (13: Permission denied)":                  packageadapter.FailurePermission,
		"Error: This command has to be run with superuser privileges (are you root?)": packageadapter.FailurePermission,
		"Error: Cache-only enabled but no cache for repository":                       packageadapter.FailureMetadata,
		"error: cannot open Packages database in /var/lib/rpm":                        packageadapter.FailureExit,
		"E: Read-only file system":                                                    packageadapter.FailureRestricted,
	}
	for stderr, want := range cases {
		if got := classifyPackageStderr(stderr); got != want {
			t.Errorf("classifyPackageStderr(%q) = %q, want %q", stderr, got, want)
		}
	}
}

func TestSanitizePackageDetailRedactsCredentials(t *testing.T) {
	t.Parallel()

	secret := "top" + "secret"
	input := "Fetching https://user:" + secret + "@repo.example.com/dists stable\npassword=" + secret + " token=secrettoken"
	got := sanitizePackageDetail(input)
	if strings.Contains(got, secret) || strings.Contains(got, "secrettoken") {
		t.Errorf("sanitized detail still contains a credential: %q", got)
	}
	if !strings.Contains(got, "[redacted]") {
		t.Errorf("sanitized detail did not mark the redaction: %q", got)
	}
	if strings.Contains(got, "\n") {
		t.Errorf("sanitized detail is not single-line: %q", got)
	}
}
