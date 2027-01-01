package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/health"
	"github.com/sagehou/FleetOps/internal/identity"
)

// exerciseAgentStartup runs after real enrollment and before starting the
// supervised Agent. No other process has the temporary key open here.
func exerciseAgentStartup(ctx context.Context, c *caseRecorder, binary, dir string) {
	run := func(wantError string, flags ...string) []byte {
		c.t.Helper()
		child, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		args := append([]string{"-data-dir", dir}, flags...)
		cmd := exec.CommandContext(child, binary, args...) // #nosec G204 // harness binary and fixed flags
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		c.NoError(child.Err(), "Agent startup probe exceeded its deadline")
		if wantError == "" {
			c.NoError(err, "check enrolled Agent transport")
		} else {
			var exit *exec.ExitError
			c.Require(errors.As(err, &exit) && exit.ExitCode() == 1 && bytes.Contains(stderr.Bytes(), []byte(wantError)),
				"Agent must reject startup for %q", wantError)
			c.Require(!bytes.Contains(stdout.Bytes(), []byte("agent runtime started")), "rejected Agent started its loops")
		}
		return stdout.Bytes()
	}

	run("plain HTTP requires AllowInsecureHTTP", "-check")
	run("plain HTTP is only accepted for a loopback address", "-check", "-allow-insecure-http", "-server", "http://192.0.2.1")
	run("unsupported TLS mode", "-check", "-allow-insecure-http", "-tls-mode", "invalid")
	c.Step("enrolled Agent diagnostic enforced the HTTP override, loopback restriction and TLS policy")

	key := filepath.Join(dir, identity.KeyFileName)
	held := key + ".held"
	c.NoError(os.Rename(key, held), "temporarily withhold the synthetic enrollment key")
	for _, flags := range [][]string{{"-allow-insecure-http"}, {"-check", "-allow-insecure-http"}} {
		run("load agent identity key for transport", flags...)
		_, err := os.Lstat(key)
		c.Require(errors.Is(err, os.ErrNotExist), "missing enrollment key was recreated")
	}
	c.NoError(os.Rename(held, key), "restore the synthetic enrollment key")
	c.Step("normal startup and diagnostic rejected the missing key without replacing it")

	out := bytes.TrimSpace(run("", "-check", "-allow-insecure-http"))
	var report health.Report
	c.NoError(json.Unmarshal(out[bytes.LastIndexByte(out, '\n')+1:], &report), "decode enrolled Agent diagnostic")
	poll := report.Capabilities["task_poll"]
	c.Require(report.State == "ok" && poll.State == "unavailable" && poll.Detail == "disabled_polling_off",
		"enrolled Agent must keep task polling off unless it is explicitly enabled")
	c.Step("restored Agent key passed local readiness with task polling off by default (disabled_polling_off)")

	// Opting in builds the signed task client from the stored identity and key (#169).
	// The --check diagnostic wires no host executor, so the loop stays disabled there.
	out = bytes.TrimSpace(run("", "-check", "-allow-insecure-http", "-task-polling"))
	report = health.Report{}
	c.NoError(json.Unmarshal(out[bytes.LastIndexByte(out, '\n')+1:], &report), "decode opted-in Agent diagnostic")
	poll = report.Capabilities["task_poll"]
	c.Require(report.State == "ok" && poll.State == "unavailable" && poll.Detail == "disabled_no_executor",
		"opted-in Agent must build the stored task client and stop at the missing executor")
	c.Step("with -task-polling the stored task client exists and task_poll reports disabled_no_executor")
}
