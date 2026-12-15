package evidencepkg

import (
	"errors"
	"fmt"
)

// Stable refusal and failure reasons. They are machine identifiers recorded in audit detail and
// returned to the caller; they are never localized sentences.
const (
	ReasonRequestInvalid           = "request_invalid"
	ReasonFormatUndeclared         = "format_undeclared"
	ReasonFormatRunMismatch        = "format_run_mismatch"
	ReasonRedactionIncomplete      = "redaction_incomplete"
	ReasonProfileMismatch          = "profile_mismatch"
	ReasonRunIntegrity             = "run_integrity"
	ReasonDocumentUnredacted       = "document_unredacted"
	ReasonDocumentDigestMismatch   = "document_digest_mismatch"
	ReasonDocumentMissing          = "document_missing"
	ReasonAttachmentDigestMismatch = "attachment_digest_mismatch"
	ReasonAttachmentMissing        = "attachment_missing"
	ReasonAttachmentQuarantined    = "attachment_quarantined"
	ReasonAttachmentUnscanned      = "attachment_unscanned"
	ReasonAttachmentStatus         = "attachment_status"
	ReasonLayout                   = "layout_invalid"
	ReasonEntryDuplicate           = "entry_duplicate"
	ReasonPasswordInvalid          = "package_password_invalid"
	ReasonPasswordUnexpected       = "package_password_unexpected"
	ReasonPackageTooLarge          = "package_too_large"
	ReasonManifestInvalid          = "manifest_invalid"
	ReasonMissingEvidence          = "missing_evidence_invalid"
	ReasonNoDeliverableEntries     = "no_deliverable_entries"
)

var (
	// ErrRefused reports that a package was refused before it was written.
	ErrRefused = errors.New("evidence package refused")
	// ErrIntegrity reports a package that does not match its recorded digest.
	ErrIntegrity = errors.New("evidence package integrity check failed")
	// ErrPassword reports a missing, malformed or non-matching AES-256 password.
	ErrPassword = errors.New("evidence package password is invalid")
	// ErrLimit reports an archive that would need ZIP64, which this writer does not produce.
	ErrLimit = errors.New("evidence package exceeds the bounded ZIP format limits")
	// ErrMissingEvidence reports a declared absence the contract cannot describe.
	ErrMissingEvidence = errors.New("missing evidence declaration is invalid")
)

// Refusal is a package refusal with its stable reason.
//
// It always wraps ErrRefused, so a caller that only cares that packaging was refused can test
// errors.Is(err, ErrRefused) and a caller that needs the reason can read RefusalReason.
type Refusal struct {
	Reason string
	Err    error
}

// Error implements error.
func (r *Refusal) Error() string {
	if r == nil {
		return ErrRefused.Error()
	}
	return fmt.Sprintf("%s: %v", r.Reason, r.Err)
}

// Unwrap exposes the wrapped cause.
func (r *Refusal) Unwrap() error {
	if r == nil {
		return nil
	}
	return r.Err
}

// IntegrityError is a failed digest, authentication or manifest check.
//
// It is returned instead of a partially opened package: a caller never receives entries from an
// archive that failed verification.
type IntegrityError struct {
	Reason string
	Err    error
}

// Error implements error.
func (e *IntegrityError) Error() string {
	if e == nil {
		return ErrIntegrity.Error()
	}
	return fmt.Sprintf("%s: %v", e.Reason, e.Err)
}

// Unwrap exposes the wrapped cause.
func (e *IntegrityError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is reports every integrity failure as ErrIntegrity.
func (e *IntegrityError) Is(target error) bool { return target == ErrIntegrity }

// RefusalReason reports the stable reason of a refusal, if the error is one.
func RefusalReason(err error) string {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal.Reason
	}
	return ""
}

// refuse builds a refusal with its stable reason.
func refuse(reason, format string, args ...any) error {
	return &Refusal{Reason: reason, Err: fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))}
}

// refuseCause builds a refusal that keeps its cause in the error chain.
func refuseCause(reason string, cause error) error {
	return &Refusal{Reason: reason, Err: fmt.Errorf("%w: %w", ErrRefused, cause)}
}

// integrityFailure builds an integrity error with its stable reason.
func integrityFailure(reason, format string, args ...any) error {
	return &IntegrityError{Reason: reason, Err: fmt.Errorf("%w: %s", ErrIntegrity, fmt.Sprintf(format, args...))}
}
