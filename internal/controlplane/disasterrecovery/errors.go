package disasterrecovery

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Error is a classified disaster-recovery failure. Code is a stable machine value and Detail is
// already bounded, so it is safe to put in a batch, drill or workflow record.
type Error struct {
	Code   string
	Detail string
	Err    error
}

// Error renders the stable code and the bounded detail.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return fmt.Sprintf("disaster recovery %s: %s", e.Code, e.Detail)
	}
	return fmt.Sprintf("disaster recovery %s", e.Code)
}

// Unwrap exposes the cause for errors.Is/errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CodeOf returns the stable code of a recovery failure. Context cancellation and deadlines are
// classified first, then a classified Error, and finally an internal error rather than a guessed
// code.
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	var classified *Error
	if errors.As(err, &classified) {
		return classified.Code
	}
	switch {
	case errors.Is(err, context.Canceled):
		return domain.DRCodeCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return domain.DRCodeTimeout
	default:
		return domain.DRCodeInternal
	}
}

// CodeOfOrFallback returns CodeOf(err), or fallback when err carries no explicit classification.
func CodeOfOrFallback(err error, fallback string) string {
	code := CodeOf(err)
	if code != domain.DRCodeInternal {
		return code
	}
	return fallback
}

// DetailOf returns the bounded detail of a failure.
func DetailOf(err error) string {
	if err == nil {
		return ""
	}
	var classified *Error
	if errors.As(err, &classified) && classified.Detail != "" {
		return classified.Detail
	}
	return boundedDetail(err.Error())
}

// newError builds a classified failure.
func newError(code, detail string, cause error) error {
	return &Error{Code: code, Detail: boundedDetail(detail), Err: cause}
}

// newErrorf builds a classified failure from a formatted detail.
func newErrorf(code, format string, args ...any) error {
	return &Error{Code: code, Detail: boundedDetail(fmt.Sprintf(format, args...))}
}

// boundedDetail collapses whitespace and bounds the value to maxDetailBytes. Operational detail is
// never a secret, but a long path or JSON blob would otherwise make a status document unreadable.
func boundedDetail(text string) string {
	collapsed := strings.Join(strings.Fields(text), " ")
	if len(collapsed) <= maxDetailBytes {
		return collapsed
	}
	runes := []rune(collapsed)
	if len(runes) <= maxDetailBytes {
		return collapsed
	}
	return string(runes[:maxDetailBytes]) + "…"
}

const maxDetailBytes = 1024
