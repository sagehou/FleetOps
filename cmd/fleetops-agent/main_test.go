package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunVersionPrintsBuildJSON(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := run([]string{"-version"}, &out); err != nil {
		t.Fatalf("run(-version): %v", err)
	}

	var info struct {
		Version string `json:"version"`
		GOOS    string `json:"goos"`
		GOARCH  string `json:"goarch"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &info); err != nil {
		t.Fatalf("version output is not valid JSON: %v (output %q)", err, out.String())
	}
	if info.Version == "" || info.GOOS == "" || info.GOARCH == "" {
		t.Errorf("incomplete build information: %q", out.String())
	}
}

func TestRunRejectsUnknownLogFormat(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"-log-format", "xml"}, &out)
	if err == nil {
		t.Fatal("expected an error for an unsupported log format")
	}
	if !strings.Contains(err.Error(), "unsupported log format") {
		t.Errorf("error = %q, want it to mention the unsupported log format", err)
	}
}

func TestRunRejectsPositionalArguments(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := run([]string{"unexpected"}, &out)
	if err == nil {
		t.Fatal("expected an error for positional arguments")
	}
	if !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Errorf("error = %q, want it to mention positional arguments", err)
	}
}

func TestRunRejectsUnknownFlag(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := run([]string{"-nope"}, &out); err == nil {
		t.Fatal("expected an error for an unknown flag")
	}
}
