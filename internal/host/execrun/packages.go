package execrun

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"regexp"
	"strings"
	"time"

	packageadapter "github.com/sagehou/FleetOps/internal/host/packages"
)

// Package runner defaults. They are absolute paths so a manipulated PATH cannot substitute a
// different program: the only caller-controlled part of a call is the manager name, and the
// adapter's fixed argv already limits that to apt-get, dnf or rpm.
const (
	// DefaultAptGet is the fixed apt-get path.
	DefaultAptGet = "/usr/bin/apt-get"
	// DefaultDNF is the fixed dnf path.
	DefaultDNF = "/usr/bin/dnf"
	// DefaultRPM is the fixed rpm path.
	DefaultRPM = "/usr/bin/rpm"
	// DefaultDPKGQuery is the fixed dpkg-query path used only for installed-version read-back.
	DefaultDPKGQuery = "/usr/bin/dpkg-query"
	// packageMaxOutputBytes bounds one command's stdout. The adapter applies its own configured
	// bound; this ceiling only keeps a hostile or broken host from filling memory.
	packageMaxOutputBytes = 4 << 20
	// packageMaxDetailBytes bounds the sanitized stderr snippet.
	packageMaxDetailBytes = 512
)

// PackageRunner executes the package adapter's fixed argv without a shell.
//
// It lives in execrun with the systemd runner: this package is the only one in the Agent tree
// that imports os/exec, and the process entrypoint is the only place that constructs it. The
// environment is replaced rather than inherited, so a credential in the Agent's environment is
// never passed to a package manager, and a non-interactive frontend is fixed.
type PackageRunner struct {
	binaries map[string]string
}

var _ packageadapter.Runner = (*PackageRunner)(nil)

// NewPackageRunner returns the production runner with the documented absolute binaries.
func NewPackageRunner() *PackageRunner {
	return &PackageRunner{binaries: map[string]string{
		"apt-get":    DefaultAptGet,
		"dnf":        DefaultDNF,
		"rpm":        DefaultRPM,
		"dpkg-query": DefaultDPKGQuery,
	}}
}

// Run implements packageadapter.Runner.
//
// argv[0] must be one of the allowlisted manager names. A caller cannot substitute a different
// program, add a shell, or pass an arbitrary command line: the production runner has no API for
// that, and every argument after the program is the adapter's fixed text.
func (r *PackageRunner) Run(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, &packageadapter.RunError{Kind: packageadapter.FailureExit, Detail: "empty argument list"}
	}
	path, allowed := r.binaries[argv[0]]
	if !allowed {
		return nil, &packageadapter.RunError{
			Kind:   packageadapter.FailureExit,
			Argv:   append([]string(nil), argv...),
			Detail: "program is not in the package-manager allowlist",
		}
	}
	for _, argument := range argv {
		if strings.ContainsRune(argument, '\x00') {
			return nil, &packageadapter.RunError{
				Kind:   packageadapter.FailureExit,
				Argv:   append([]string(nil), argv...),
				Detail: "argument contains a NUL byte",
			}
		}
	}

	full := make([]string, 0, len(argv))
	full = append(full, path)
	full = append(full, argv[1:]...)

	// #nosec G204 -- the program is an absolute, operator-fixed path and every argument is the
	// adapter's fixed text. There is no shell and no request-supplied command.
	command := exec.CommandContext(ctx, full[0], full[1:]...)
	command.Dir = "/"
	command.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
		"LANGUAGE=C",
		"DEBIAN_FRONTEND=noninteractive",
		"APT_LISTCHANGES_FRONTEND=none",
		"HOME=/nonexistent",
		"TERM=dumb",
	}
	command.WaitDelay = 2 * time.Second

	var stdout strings.Builder
	var stderr strings.Builder
	command.Stdout = &boundedWriter{target: &stdout, limit: packageMaxOutputBytes + 1}
	command.Stderr = &boundedWriter{target: &stderr, limit: packageMaxDetailBytes}

	runErr := command.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if runErr != nil {
		return nil, classifyPackageFailure(full, runErr, stderr.String(), stdout.String())
	}
	if stdout.Len() > packageMaxOutputBytes {
		return nil, &packageadapter.RunError{
			Kind:   packageadapter.FailureOutputTooLarge,
			Argv:   append([]string(nil), argv...),
			Detail: "",
		}
	}
	return []byte(stdout.String()), nil
}

// classifyPackageFailure maps an exec failure onto the adapter's failure kinds.
func classifyPackageFailure(argv []string, runErr error, stderr, stdout string) error {
	detail := sanitizePackageDetail(stderr)
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		return &packageadapter.RunError{
			Kind:   packageStartKind(runErr),
			Argv:   append([]string(nil), argv...),
			Detail: detail,
		}
	}
	status := exitErr.ExitCode()
	kind := classifyPackageStderr(stderr)
	if kind == packageadapter.FailureExit && status == 100 {
		// dnf's documented "updates are available" convention. The adapter decides whether 100
		// is an answer or an error; the runner only preserves the output for that decision.
		return &packageadapter.RunError{
			Kind:   packageadapter.FailureExit,
			Argv:   append([]string(nil), argv...),
			Status: status,
			Detail: detail,
			Output: boundPackageOutput(stdout),
		}
	}
	return &packageadapter.RunError{
		Kind:   kind,
		Argv:   append([]string(nil), argv...),
		Status: status,
		Detail: detail,
	}
}

// packageStartKind classifies a failure to start the program.
func packageStartKind(runErr error) packageadapter.FailureKind {
	switch {
	case errors.Is(runErr, exec.ErrNotFound), errors.Is(runErr, fs.ErrNotExist):
		return packageadapter.FailureNotFound
	case errors.Is(runErr, fs.ErrPermission):
		return packageadapter.FailurePermission
	default:
		return packageadapter.FailureExit
	}
}

// classifyPackageStderr reads the documented failure messages.
//
// Permission is checked before a lock because a lock file that cannot be opened for lack of
// privilege also contains the word "lock"; reporting that as a transient lock would hide a real
// configuration problem. Everything unrecognised stays a failed query rather than being guessed
// as an empty update list.
func classifyPackageStderr(stderr string) packageadapter.FailureKind {
	lowered := strings.ToLower(stderr)
	switch {
	case strings.Contains(lowered, "permission denied"),
		strings.Contains(lowered, "are you root"),
		strings.Contains(lowered, "must be root"),
		strings.Contains(lowered, "not authorized"),
		strings.Contains(lowered, "operation not permitted"),
		strings.Contains(lowered, "access denied"):
		return packageadapter.FailurePermission
	case strings.Contains(lowered, "could not get lock"),
		strings.Contains(lowered, "unable to acquire"),
		strings.Contains(lowered, "is another process using it"),
		strings.Contains(lowered, "frontend lock"),
		strings.Contains(lowered, "waiting for cache lock"),
		strings.Contains(lowered, "cache lock"):
		return packageadapter.FailureLocked
	case strings.Contains(lowered, "cache-only enabled but no cache"),
		strings.Contains(lowered, "no cache for repository"),
		strings.Contains(lowered, "no package lists"),
		strings.Contains(lowered, "unable to locate package lists"),
		strings.Contains(lowered, "package lists or status file could not be parsed"),
		strings.Contains(lowered, "metadata cache"):
		return packageadapter.FailureMetadata
	case strings.Contains(lowered, "no space left on device"),
		strings.Contains(lowered, "not enough free space"),
		strings.Contains(lowered, "insufficient disk space"),
		strings.Contains(lowered, "disk full"):
		return packageadapter.FailureDiskFull
	case strings.Contains(lowered, "dpkg was interrupted"),
		strings.Contains(lowered, "dpkg --configure -a"),
		strings.Contains(lowered, "rpmdb needs recovery"),
		strings.Contains(lowered, "package database is corrupt"),
		strings.Contains(lowered, "needs to be reinstalled"):
		return packageadapter.FailureNeedsRepair
	case strings.Contains(lowered, "could not resolve"),
		strings.Contains(lowered, "temporary failure resolving"),
		strings.Contains(lowered, "network is unreachable"),
		strings.Contains(lowered, "connection failed"),
		strings.Contains(lowered, "failed to download"),
		strings.Contains(lowered, "cannot download"):
		return packageadapter.FailureNetwork
	case strings.Contains(lowered, "read-only file system"):
		return packageadapter.FailureRestricted
	default:
		return packageadapter.FailureExit
	}
}

// boundPackageOutput copies a bounded stdout prefix for the dnf exit-100 path.
func boundPackageOutput(output string) []byte {
	if len(output) > packageMaxOutputBytes {
		output = output[:packageMaxOutputBytes]
	}
	return []byte(output)
}

// Credential-bearing URL and assignment fragments are removed before a diagnostic is kept.
var (
	packageURLCredentials = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@`)
	packageSecretValue    = regexp.MustCompile(`(?i)(password|passwd|token|secret)=[^\s]+`)
)

// sanitizePackageDetail renders a bounded, single-line, credential-free diagnostic.
func sanitizePackageDetail(stderr string) string {
	text := strings.TrimSpace(stderr)
	if text == "" {
		return ""
	}
	text = strings.Join(strings.Fields(text), " ")
	text = packageURLCredentials.ReplaceAllString(text, "${1}[redacted]@")
	text = packageSecretValue.ReplaceAllString(text, "${1}=[redacted]")
	if len(text) > packageMaxDetailBytes {
		text = text[:packageMaxDetailBytes]
	}
	return text
}

// String renders the runner for a log line.
func (r *PackageRunner) String() string {
	return fmt.Sprintf("package-runner(apt-get=%s, dnf=%s, rpm=%s, dpkg-query=%s)",
		r.binaries["apt-get"], r.binaries["dnf"], r.binaries["rpm"], r.binaries["dpkg-query"])
}
