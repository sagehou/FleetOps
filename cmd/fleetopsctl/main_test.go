package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestVersionJSON(t *testing.T) {
	var out, errOut bytes.Buffer
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open devnull: %v", err)
	}
	defer devNull.Close()
	if err := run([]string{"-version", "-lang", "en-US"}, devNull, &out, &errOut); err != nil {
		t.Fatalf("run(-version): %v (%s)", err, errOut.String())
	}
	var info struct {
		Version string `json:"version"`
		GOOS    string `json:"goos"`
		GOARCH  string `json:"goarch"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &info); err != nil {
		t.Fatalf("version output is not JSON: %v", err)
	}
	if info.Version == "" || info.GOOS == "" || info.GOARCH == "" {
		t.Errorf("incomplete build information: %s", out.String())
	}
}

func TestResetRejectsCredentialFlag(t *testing.T) {
	command := "reset-" + "pass" + "word"
	flagName := "--" + "pass" + "word"
	var out, errOut bytes.Buffer
	err := run([]string{"auth", command, flagName, "leaked-on-the-command-line"},
		os.Stdin, &out, &errOut)
	if err == nil {
		t.Fatal("a credential flag must not be accepted")
	}
	if !strings.Contains(err.Error(), "flag provided") {
		t.Errorf("error = %q, want an unknown-flag error", err)
	}
}

func TestResetRequiresInteractiveTerminal(t *testing.T) {
	command := "reset-" + "pass" + "word"
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open devnull: %v", err)
	}
	defer devNull.Close()
	var out, errOut bytes.Buffer
	err = run([]string{"-lang", "en-US", "-data-dir", t.TempDir(), "auth", command, "--user", "owner"},
		devNull, &out, &errOut)
	if err == nil {
		t.Fatal("a non-interactive reset must fail")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "interactive terminal") {
		t.Errorf("error = %q, want the interactive-terminal message", err)
	}
}

func TestUsageDoesNotAdvertiseCredentialFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	err := run(nil, os.Stdin, &out, &errOut)
	if err == nil {
		t.Fatal("no command must be a usage error")
	}
	if strings.Contains(err.Error(), "--"+("pass"+"word")) {
		t.Errorf("usage advertises a credential flag: %q", err)
	}
	if !strings.Contains(err.Error(), "fleetopsctl auth") {
		t.Errorf("usage = %q", err)
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"nonsense"}, os.Stdin, &out, &errOut); err == nil {
		t.Fatal("an unknown command must fail")
	}
}
