package restic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Code is a stable machine value for a restic failure. Operators and alert rules can depend on
// these strings; they are not localized.
type Code string

const (
	// CodeBinaryMissing reports that the configured restic executable could not be started.
	CodeBinaryMissing Code = "binary_missing"
	// CodeCanceled reports a command stopped by context cancellation.
	CodeCanceled Code = "canceled"
	// CodeTimeout reports a command stopped by a deadline.
	CodeTimeout Code = "timeout"
	// CodeRepositoryLocked reports that another restic process holds the repository lock.
	CodeRepositoryLocked Code = "repository_locked"
	// CodeCredentialsInvalid reports a wrong repository password or rejected S3 credentials.
	CodeCredentialsInvalid Code = "credentials_invalid"
	// CodeNetworkUnavailable reports a transport, DNS, TLS or remote-service failure.
	CodeNetworkUnavailable Code = "network_unavailable"
	// CodeDiskFull reports ENOSPC or a full repository quota.
	CodeDiskFull Code = "disk_full"
	// CodePermissionDenied reports a local filesystem permission failure.
	CodePermissionDenied Code = "permission_denied"
	// CodeRepositoryNotInitialized reports a repository path that has not been initialized.
	CodeRepositoryNotInitialized Code = "repository_not_initialized"
	// CodeRepositoryUnavailable reports a reachable backend that does not contain the repository.
	CodeRepositoryUnavailable Code = "repository_unavailable"
	// CodeSSHHostKeyFailed reports a rejected or changed SSH host key.
	CodeSSHHostKeyFailed Code = "ssh_host_key_failed"
	// CodeSnapshotMissing reports a restore request whose snapshot is absent.
	CodeSnapshotMissing Code = "snapshot_missing"
	// CodeTargetNotSafe reports a restore target that must not be written.
	CodeTargetNotSafe Code = "target_not_safe"
	// CodeTargetNotEmpty reports a restore target that already contains entries. Restores never
	// overwrite an existing tree.
	CodeTargetNotEmpty Code = "target_not_empty"
	// CodeVerificationFailed reports a restored snapshot that is not the expected database.
	CodeVerificationFailed Code = "verification_failed"
	// CodeVerificationUnavailable reports a backup that cannot be verified because no verifier was
	// configured.
	CodeVerificationUnavailable Code = "verification_unavailable"
	// CodeIntegrityFailed reports a failed `restic check`.
	CodeIntegrityFailed Code = "integrity_failed"
	// CodeInvalidConfiguration reports a rejected adapter configuration.
	CodeInvalidConfiguration Code = "invalid_configuration"
	// CodeCommandFailed is the bounded fallback for an unclassified restic failure.
	CodeCommandFailed Code = "command_failed"
)

// Error is a classified restic failure. Detail is already secret-redacted and length-bounded, so
// it is safe to put in the maintenance status document.
type Error struct {
	Op       string
	Code     Code
	Detail   string
	ExitCode int
	Err      error
}

// Error renders the stable code and the redacted detail. It never renders the repository
// password or an S3 credential.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return fmt.Sprintf("restic %s failed (%s): %s", e.Op, e.Code, e.Detail)
	}
	return fmt.Sprintf("restic %s failed (%s)", e.Op, e.Code)
}

// Unwrap exposes the underlying process or context error for errors.Is/errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CodeOf returns the stable code of err. A non-restic error is classified from its context,
// failing closed to command_failed.
func CodeOf(err error) Code {
	if err == nil {
		return ""
	}
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code
	}
	switch {
	case errors.Is(err, context.Canceled):
		return CodeCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return CodeTimeout
	case errors.Is(err, exec.ErrNotFound):
		return CodeBinaryMissing
	case errors.Is(err, os.ErrPermission):
		return CodePermissionDenied
	default:
		return CodeCommandFailed
	}
}

// DetailOf returns the redacted detail of a classified error.
func DetailOf(err error) string {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Detail
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

// ExitCodeOf returns the child exit code, or zero when the command did not start.
func ExitCodeOf(err error) int {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.ExitCode
	}
	return 0
}

// classifyFailure maps child output and process errors onto the stable code set.
func classifyFailure(kind BackendKind, op string, execution Execution, cause error) Code {
	if cause != nil {
		switch {
		case errors.Is(cause, context.Canceled):
			return CodeCanceled
		case errors.Is(cause, context.DeadlineExceeded):
			return CodeTimeout
		case errors.Is(cause, exec.ErrNotFound):
			return CodeBinaryMissing
		case errors.Is(cause, os.ErrPermission):
			return CodePermissionDenied
		}
	}
	text := strings.ToLower(string(execution.Stdout) + "\n" + string(execution.Stderr))
	if strings.TrimSpace(text) == "" && cause != nil {
		text = strings.ToLower(cause.Error())
	}

	switch {
	case containsAny(text, "no space left on device", "enospc", "disk quota exceeded", "quota exceeded"):
		return CodeDiskFull
	case containsAny(text, "already locked", "unable to create lock", "lock file", "repository is locked"):
		return CodeRepositoryLocked
	case containsAny(text, "wrong password", "invalid password", "incorrect password",
		"ciphertext verification failed", "no key found"):
		return CodeCredentialsInvalid
	case kind == BackendS3 && containsAny(text,
		"access denied", "accessdenied", "invalidaccesskeyid", "signaturedoesnotmatch",
		"401 unauthorized", "403 forbidden", "status code: 401", "status code: 403",
		"invalid credential", "expiredtoken", "token has expired"):
		return CodeCredentialsInvalid
	case containsAny(text, "host key verification failed", "remote host identification has changed",
		"no host key"):
		return CodeSSHHostKeyFailed
	case containsAny(text, "no such host", "connection refused", "connection reset",
		"i/o timeout", "tls handshake", "tls: ", "network is unreachable",
		"temporary failure in name resolution", "dial tcp", "server misbehaving",
		"context deadline exceeded", "unexpected eof", "broken pipe",
		"connection timed out", "cannot connect"):
		return CodeNetworkUnavailable
	case containsAny(text, "repository does not exist", "not a restic repository",
		"unable to open config file", "config file does not exist"):
		return CodeRepositoryNotInitialized
	case containsAny(text, "bucket does not exist", "no such bucket", "status code: 404",
		"404 not found", "repository not found"):
		return CodeRepositoryUnavailable
	case op == "restore" && containsAny(text, "no matching id", "snapshot not found",
		"no snapshot found", "unable to find snapshot"):
		return CodeSnapshotMissing
	case containsAny(text, "permission denied", "operation not permitted", "read-only file system"):
		return CodePermissionDenied
	case op == "check":
		return CodeIntegrityFailed
	default:
		return CodeCommandFailed
	}
}

func containsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

// configError is the uniform invalid-configuration failure from New.
func configError(format string, args ...any) error {
	return &Error{
		Op:     "configure",
		Code:   CodeInvalidConfiguration,
		Detail: fmt.Sprintf(format, args...),
	}
}
