package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestNewHandlerSupportsKnownFormats(t *testing.T) {
	t.Parallel()

	for _, format := range []string{FormatJSON, FormatText} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer
			handler, err := NewHandler(format, &buf)
			if err != nil {
				t.Fatalf("NewHandler(%q): %v", format, err)
			}
			if handler == nil {
				t.Fatalf("NewHandler(%q) returned a nil handler", format)
			}
		})
	}
}

func TestNewHandlerJSONEmitsOneObjectPerRecord(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	handler, err := NewHandler(FormatJSON, &buf)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	slog.New(handler).Info("started", slog.String("service", "fleetops-agent"))

	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &record); err != nil {
		t.Fatalf("output is not valid JSON: %v (output %q)", err, buf.String())
	}
	if record["msg"] != "started" {
		t.Errorf("msg = %v, want started", record["msg"])
	}
	if record["service"] != "fleetops-agent" {
		t.Errorf("service = %v, want fleetops-agent", record["service"])
	}
	if record["level"] != "INFO" {
		t.Errorf("level = %v, want INFO", record["level"])
	}
}

func TestNewHandlerRejectsUnknownFormat(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	handler, err := NewHandler("xml", &buf)
	if err == nil {
		t.Fatal("expected an error for an unsupported log format")
	}
	if handler != nil {
		t.Error("expected a nil handler alongside the error")
	}
	if !strings.Contains(err.Error(), "unsupported log format") {
		t.Errorf("error = %q, want it to mention the unsupported log format", err)
	}
}
