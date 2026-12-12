// Package logging provides the structured logging setup shared by the FleetOps
// Control Plane and Agent binaries.
//
// Both processes emit JSON by default so their output can be collected and
// indexed without a parsing shim, and offer plain text for interactive use.
package logging

import (
	"fmt"
	"io"
	"log/slog"
)

// FormatJSON selects one JSON object per log record.
const FormatJSON = "json"

// FormatText selects the human-readable slog text handler.
const FormatText = "text"

// NewHandler builds a slog handler for the named format, writing to w.
//
// An unknown format is an error rather than a fallback so a typo in a service
// unit fails loudly at startup instead of silently changing the log schema that
// downstream collection depends on.
func NewHandler(format string, w io.Writer) (slog.Handler, error) {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}

	switch format {
	case FormatJSON:
		return slog.NewJSONHandler(w, opts), nil
	case FormatText:
		return slog.NewTextHandler(w, opts), nil
	default:
		return nil, fmt.Errorf("unsupported log format %q: want %q or %q", format, FormatJSON, FormatText)
	}
}
