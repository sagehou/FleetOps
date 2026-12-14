package redaction

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// The scanner contract.
//
// A scanner is optional and disabled by default. "Disabled" is an explicit state in the report,
// not the absence of one: an attachment scanned by nobody must say so, and must never be described
// as clean. The states are distinct facts:
//
//	clean        a configured scanner inspected the content and found nothing;
//	infected     a signature matched; the attachment is quarantined;
//	failed       the scanner ran and could not finish the scan;
//	timeout      the scan exceeded its bounded deadline;
//	unavailable  the scanner could not be reached; the export is refused;
//	disabled     no scanner is configured; ordinary ZIP excludes the file;
//	unscanned    the content is deliberately not inspected, such as an encrypted archive.
//
// Only a configured scanner can produce clean, infected, failed, timeout or unavailable. The
// non-scanning states are produced by this package, never guessed at by a caller.

// ErrScanFailed reports a scanner that ran and could not complete a scan.
var ErrScanFailed = errors.New("scan failed")

// ErrScanTimeout reports a scan that exceeded its bounded deadline.
//
// It is distinct from ErrScanFailed and from domain.ErrScanUnavailable on purpose: a timeout is a
// bounded, expected outcome that excludes the file, while an unreachable scanner blocks the export
// altogether. Collapsing the two would turn a slow scan into a dependency outage.
var ErrScanTimeout = errors.New("scan timed out")

// ScanRequest is what a scanner is asked to inspect.
type ScanRequest struct {
	// Path is the attachment's package-relative path. It is untrusted display data only.
	Path string
	// DeclaredType and DetectedType are the validated types.
	DeclaredType string
	DetectedType string
	// Content is the attachment bytes.
	Content []byte
}

// Scanner is the engine contract. A production adapter wraps ClamAV; tests use a fake.
type Scanner interface {
	// Name identifies the engine for the report.
	Name() string
	// Scan inspects one attachment. It must return a ScanOutcome with a declared status; an
	// error return is treated as an unavailable or failed scan depending on its kind.
	Scan(ctx context.Context, request ScanRequest) (domain.ScanOutcome, error)
}

// VersionRefresher is implemented by a scanner whose signature database version can be so stale in a
// local cache that a caller must ask it to re-read the daemon.
//
// The false-positive release is exactly that caller: it compares the rescan's signature version
// against the one that produced the detection, so a cached old value would make an operator's
// database update invisible and every release would be refused as "signatures not updated".
type VersionRefresher interface {
	// RefreshVersion discards any cached version and returns the version now in effect.
	RefreshVersion(ctx context.Context) string
}

// DisabledScanner is the default scanner when none is configured.
//
// It reports the explicit `disabled` state and names no engine. It never reports clean, and an
// attachment it covers is excluded from the ordinary ZIP.
type DisabledScanner struct{}

// Name implements Scanner.
func (DisabledScanner) Name() string { return "none" }

// Scan implements Scanner.
func (DisabledScanner) Scan(_ context.Context, _ ScanRequest) (domain.ScanOutcome, error) {
	return NewNonScanningOutcome(domain.ScanStatusDisabled,
		"no malware scanner is configured", time.Now().UTC()), nil
}

// NewNonScanningOutcome builds an explicit non-scanning report.
//
// It is the only way to produce `disabled` or `unscanned`: the engine is `none` and the signature
// version is empty, because no signature database was consulted.
func NewNonScanningOutcome(status domain.ScanStatus, detail string, at domain.Timestamp) domain.ScanOutcome {
	return domain.ScanOutcome{
		Status:    status,
		Engine:    "none",
		Detail:    detail,
		ScannedAt: at.UTC(),
	}
}

// ScanAttachment runs the configured scanner over one validated attachment and derives its record.
//
// The inclusion decision is derived from the scan status and the target format, never supplied.
// A scanner error that is not a classified outcome is reported as `unavailable`: assuming it was
// a clean miss would let an outage pass content through, while assuming failure would misdescribe
// a reachable engine that rejected one file. An unavailable scanner returns an error wrapping
// domain.ErrScanUnavailable, so the caller refuses the export instead of packaging unscanned bytes.
func ScanAttachment(ctx context.Context, scanner Scanner, attachment ValidatedAttachment,
	format domain.ExportFormat, allowUnscanned bool, at domain.Timestamp) (domain.AttachmentScan, error) {
	if attachment.DetectedType == "" || attachment.ContentDigest == "" {
		return domain.AttachmentScan{}, errors.New("scan requires a validated attachment")
	}
	if at.IsZero() {
		return domain.AttachmentScan{}, errors.New("scan requires an instant")
	}
	if scanner == nil {
		scanner = DisabledScanner{}
	}
	outcome, err := scanner.Scan(ctx, ScanRequest{
		Path:         attachment.Path,
		DeclaredType: attachment.DeclaredType,
		DetectedType: attachment.DetectedType,
		Content:      attachment.Content,
	})
	if err != nil {
		// The error's classification decides the status, and the scanner's own report is kept when
		// it already named a declared state. A timeout stays a timeout: an engine that was reachable
		// but slow must not be reported as an outage, or the export would be refused for a reason
		// that is not true. Only an unclassified error, an explicit unavailable report or an
		// unreachable dependency maps to `unavailable`.
		switch {
		case errors.Is(err, ErrScanTimeout), outcome.Status == domain.ScanStatusTimeout:
			outcome = domain.ScanOutcome{
				Status:    domain.ScanStatusTimeout,
				Engine:    scannerName(scanner),
				Detail:    "the scan exceeded its deadline",
				ScannedAt: at.UTC(),
			}
		case errors.Is(err, ErrScanFailed), outcome.Status == domain.ScanStatusFailed:
			outcome = domain.ScanOutcome{
				Status:    domain.ScanStatusFailed,
				Engine:    scannerName(scanner),
				Detail:    "the scanner could not complete the scan",
				ScannedAt: at.UTC(),
			}
		default:
			outcome = domain.ScanOutcome{
				Status:    domain.ScanStatusUnavailable,
				Engine:    scannerName(scanner),
				Detail:    "the scanner could not be reached",
				ScannedAt: at.UTC(),
			}
		}
	}
	if outcome.ScannedAt.IsZero() {
		outcome.ScannedAt = at.UTC()
	}
	if outcome.Engine == "" {
		outcome.Engine = scannerName(scanner)
	}
	if err := outcome.Validate(); err != nil {
		// A scanner that returned an incoherent report is an unavailable engine, not a pass.
		outcome = domain.ScanOutcome{
			Status:    domain.ScanStatusUnavailable,
			Engine:    scannerName(scanner),
			Detail:    "the scanner returned an invalid report",
			ScannedAt: at.UTC(),
		}
	}
	scan := domain.AttachmentScan{
		ID:            attachment.ID,
		Path:          attachment.Path,
		DeclaredType:  attachment.DeclaredType,
		DetectedType:  attachment.DetectedType,
		SizeBytes:     attachment.SizeBytes,
		ContentDigest: attachment.ContentDigest,
		Scan:          outcome,
	}
	decision, decisionErr := scan.Decision(format, allowUnscanned)
	if decisionErr != nil {
		// The record is returned alongside the refusal on purpose: a preview has to be able to show
		// which attachment could not be scanned, while the export path must not proceed. The status
		// stays `excluded` because nothing may be packaged, and the error is what stops the run.
		scan.Status = contract.ManifestEntryStatusExcluded
		return scan, decisionErr
	}
	scan.Status = decision
	if err := scan.Validate(); err != nil {
		return domain.AttachmentScan{}, err
	}
	return scan, nil
}

// scannerName safely reads a scanner's name.
func scannerName(scanner Scanner) string {
	if scanner == nil {
		return "none"
	}
	name := strings.TrimSpace(scanner.Name())
	if name == "" {
		return "unknown"
	}
	return name
}

// ScanStatusOf reduces a scanner error to its stable status.
//
// An error is never treated as clean: it maps to timeout, failed or unavailable by its kind.
func ScanStatusOf(err error) domain.ScanStatus {
	switch {
	case err == nil:
		return domain.ScanStatusClean
	case errors.Is(err, ErrScanTimeout):
		return domain.ScanStatusTimeout
	case errors.Is(err, ErrScanFailed):
		return domain.ScanStatusFailed
	default:
		return domain.ScanStatusUnavailable
	}
}
