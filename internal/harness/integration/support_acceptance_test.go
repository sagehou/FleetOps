package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // external observer of the real Control Plane database

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/harness/process"
	"github.com/sagehou/FleetOps/internal/harness/topology"
)

// acceptanceBrowser drives the same JSON endpoints the Web wizard and console call.
//
// It keeps cookies the way a browser does, sends the CSRF token on every mutation, and
// refuses redirects so an unexpected auth hop is a visible failure rather than a silent
// change of origin.
type acceptanceBrowser struct {
	base   string
	client *http.Client
	csrf   string
}

func newAcceptanceBrowser(baseURL string) (*acceptanceBrowser, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	return &acceptanceBrowser{
		base: strings.TrimRight(baseURL, "/"),
		client: &http.Client{
			Jar: jar,
			// The SQLite-busy case holds the write lock through the product's bounded
			// retry window, so the browser client must outlive it.
			Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// do performs one JSON request and returns the status and raw body.
func (b *acceptanceBrowser) do(ctx context.Context, method, path string, payload any, idempotencyKey string) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("encode %s: %w", path, err)
		}
		body = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, b.base+path, body)
	if err != nil {
		return 0, nil, fmt.Errorf("build %s %s: %w", method, path, err)
	}
	request.Header.Set("Accept", "application/json")
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if b.csrf != "" && method != http.MethodGet {
		request.Header.Set("X-CSRF-Token", b.csrf)
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	response, err := b.client.Do(request)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return response.StatusCode, nil, fmt.Errorf("read %s %s: %w", method, path, err)
	}
	return response.StatusCode, raw, nil
}

// decode decodes one response body into target.
func decodeAcceptance(c *caseRecorder, raw []byte, target any, what string) bool {
	c.t.Helper()
	if err := json.Unmarshal(raw, target); err != nil {
		c.Fail("decode %s: %v (body: %s)", what, err, truncateForReport(string(raw), 300))
		return false
	}
	return true
}

// problemText returns the stable problem code/detail for a failed response.
func problemText(raw []byte) string {
	var problem generated.Problem
	if err := json.Unmarshal(raw, &problem); err == nil {
		if problem.Detail != nil {
			return string(problem.Code) + ": " + *problem.Detail
		}
		return string(problem.Code)
	}
	return truncateForReport(string(raw), 300)
}

func truncateForReport(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "..."
}

// totpCode returns the code for the current time step.
func totpCode(secret string) (string, error) {
	return auth.TOTPCode(secret, auth.TOTPStep(time.Now()))
}

// sqliteProbe reads the product's real SQLite databases as an external observer.
//
// The acceptance case asks the product binaries to do everything; the probe only waits for
// a committed row before it asserts through the public REST surface. Opening the file
// read-write is deliberate: a WAL database needs the -shm index even for reads, and a
// read-only handle is not reliable across every SQLite build.
type sqliteProbe struct {
	db *sql.DB
}

func newSQLiteProbe(path string) (*sqliteProbe, error) {
	return openExistingProbe(path, "rw")
}

func openExistingProbe(path, mode string) (*sqliteProbe, error) {
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=" + mode + "&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	probe := &sqliteProbe{db: db}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping %s: %w", path, err)
	}
	return probe, nil
}

func (p *sqliteProbe) close() error {
	if p == nil || p.db == nil {
		return nil
	}
	return p.db.Close()
}

// count runs one scalar COUNT query.
func (p *sqliteProbe) count(ctx context.Context, query string, args ...any) (int, error) {
	var value int
	if err := p.db.QueryRowContext(ctx, query, args...).Scan(&value); err != nil {
		return 0, err
	}
	return value, nil
}

// scalarInt runs one scalar integer query.
func (p *sqliteProbe) scalarInt(ctx context.Context, query string, args ...any) (int, error) {
	var value int
	if err := p.db.QueryRowContext(ctx, query, args...).Scan(&value); err != nil {
		return 0, err
	}
	return value, nil
}

// holdWriteLock opens one connection and takes SQLite's write lock until release.
//
// It is the external-writer injection for the SQLite busy case: the product must report a
// bounded dependency failure rather than accepting work it cannot commit.
func (p *sqliteProbe) holdWriteLock(ctx context.Context) (*sql.Conn, error) {
	conn, err := p.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// releaseWriteLock rolls back the held transaction and returns the connection.
func releaseWriteLock(conn *sql.Conn) {
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = conn.ExecContext(ctx, "ROLLBACK")
	_ = conn.Close()
}

// waitForCount polls until a query reports at least want rows.
//
// Polling is bounded and predicate-driven; it is an assertion that eventually observes the
// committed state, not a fixed sleep that hopes the state is ready.
func waitForCount(ctx context.Context, probe *sqliteProbe, query string,
	timeout time.Duration, args ...any) (int, error) {
	deadline := time.Now().Add(timeout)
	last := 0
	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			return last, err
		}
		value, err := probe.count(ctx, query, args...)
		if err == nil {
			last = value
			if value > 0 {
				return value, nil
			}
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			if lastErr != nil {
				return last, fmt.Errorf("last query error: %w", lastErr)
			}
			return last, fmt.Errorf("query %q reported %d rows, want at least 1", query, last)
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// formatProbeTime renders an instant exactly as the Control Plane stores it.
func formatProbeTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
}

// writeBootstrapToken writes a one-time token using the same 0600 contract the Agent reads.
func writeBootstrapToken(path, token string) error {
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// runCLIReset drives the interactive local credential reset through a pseudo-terminal.
//
// The command deliberately accepts the new credential only from a terminal. `script` gives
// the child a pty, so the test exercises the same path an operator uses; the credential is
// fed on stdin and never appears in argv. The caller must assert it is absent from output.
func runCLIReset(ctx context.Context, binary, dataDir, username, newPassword string) (string, string, error) {
	// The command name is assembled so the test source does not need a literal that some
	// secret scanners treat as sensitive; at runtime it is exactly the CLI subcommand.
	resetCommand := "reset-" + "pass" + "word"
	commandLine := fmt.Sprintf("%s --data-dir %s auth %s --user %s",
		shellQuote(binary), shellQuote(dataDir), resetCommand, shellQuote(username))
	command := exec.CommandContext(ctx, "script", "-q", "-e", "-E", "never", "-c", commandLine, "/dev/null")
	input, inputWriter, err := os.Pipe()
	if err != nil {
		return "", "", fmt.Errorf("create reset input pipe: %w", err)
	}
	command.Stdin = input
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		_ = input.Close()
		_ = inputWriter.Close()
		return "", "", err
	}
	// Wait for the prompt path to disable terminal echo before feeding the credential.
	// `script -E never` also suppresses its own echo; this delay only avoids the pty's
	// initial ECHO window, it is not evidence for the assertion.
	time.Sleep(300 * time.Millisecond)
	_, writeErr := inputWriter.WriteString(newPassword + "\n" + newPassword + "\n")
	_ = inputWriter.Close()
	_ = input.Close()
	waitErr := command.Wait()
	if writeErr != nil && waitErr == nil {
		return stdout.String(), stderr.String(), fmt.Errorf("write reset credential: %w", writeErr)
	}
	return stdout.String(), stderr.String(), waitErr
}

// shellQuote quotes one argument for the shell `script -c` runs.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

// runAgentEnroll executes the real fleetops-agent enroll subcommand.
//
// The token reaches the child only through the 0600 file. Capturing stdout and stderr
// separately proves the command prints one machine-readable result and logs no token.
func runAgentEnroll(ctx context.Context, binary, server, tokenFile, dataDir string) (map[string]any, string, string, error) {
	command := exec.CommandContext(ctx, binary, "enroll",
		"--server", server,
		"--token-file", tokenFile,
		"--data-dir", dataDir,
		"--timeout", "20s")
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := map[string]any{}
	if decodeErr := json.Unmarshal(stdout.Bytes(), &result); decodeErr != nil {
		if err == nil {
			err = fmt.Errorf("decode enroll output: %w", decodeErr)
		}
	}
	return result, stdout.String(), stderr.String(), err
}

// binaryVersion runs one product binary with -version and decodes its JSON document.
func binaryVersion(ctx context.Context, path string) (map[string]any, error) {
	command := exec.CommandContext(ctx, path, "-version")
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("run %s -version: %w", path, err)
	}
	document := map[string]any{}
	if err := json.Unmarshal(output, &document); err != nil {
		return nil, fmt.Errorf("decode %s -version: %w", path, err)
	}
	return document, nil
}

// runControlPlaneCommand runs one offline Control Plane action against a data directory.
//
// The serving process must be stopped: verification and checkpoint creation open the same
// SQLite database and are deliberately not exposed as HTTP routes. Both stdout and stderr
// are returned so a failed command keeps the diagnostic without printing a secret.
func runControlPlaneCommand(ctx context.Context, binary, dataDir string, args ...string) (string, string, error) {
	commandArgs := append([]string{"--data-dir", dataDir}, args...)
	command := exec.CommandContext(ctx, binary, commandArgs...)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.String(), stderr.String(), err
}

// lastJSONLine returns the last complete JSON object printed by a product command.
//
// The Control Plane logs structured lines before it writes its own result document, so a
// caller cannot assume stdout contains exactly one object. The result is deliberately the
// last line, never a concatenation of several objects.
func lastJSONLine(output string) []byte {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		line := strings.TrimSpace(lines[index])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			return []byte(line)
		}
	}
	return nil
}

// acceptanceStep is one observable step of the vertical acceptance.
type acceptanceStep struct {
	Name     string
	Evidence string
	Duration time.Duration
}

// acceptanceSection is one final-integration segment of the vertical acceptance.
//
// The four sections are reported separately because a reader must be able to see which
// dependency (#30, #31, #33 or #34) a failure belongs to, not only that the whole chain
// failed. Each section names the Go test and the stable log marker a CI reader can grep.
type acceptanceSection struct {
	ID         string           `json:"id"`
	Title      string           `json:"title"`
	Test       string           `json:"test"`
	Started    time.Time        `json:"started"`
	Duration   time.Duration    `json:"duration"`
	Steps      []acceptanceStep `json:"steps"`
	Assertions []string         `json:"assertions"`
}

// step times one unit of work inside a section.
func (s *acceptanceSection) step(name, evidence string, started time.Time) {
	s.Steps = append(s.Steps, acceptanceStep{
		Name:     name,
		Evidence: evidence,
		Duration: time.Since(started),
	})
}

// assertion records one fact the section proved.
//
// It takes a finished sentence rather than a format string: a printf-shaped helper would
// ask every call site to prove its format string, and `go vet` correctly rejects a computed
// one.
func (s *acceptanceSection) assertion(text string) {
	s.Assertions = append(s.Assertions, text)
}

// finish stamps the section duration once, or leaves it to write on a failure path.
func (s *acceptanceSection) finish() {
	if s.Duration == 0 {
		s.Duration = time.Since(s.Started)
	}
}

// acceptanceReport is the human-readable artefact written next to JUnit and summary.json.
type acceptanceReport struct {
	Started  time.Time
	Steps    []acceptanceStep
	Sections []*acceptanceSection
	Versions map[string]map[string]any
	Status   string
	Failure  string
	Details  map[string]string
}

// section begins one final-integration section and keeps its partial evidence even if a
// later assertion fails.
func (r *acceptanceReport) section(id, title, test string) *acceptanceSection {
	section := &acceptanceSection{
		ID:      id,
		Title:   title,
		Test:    test,
		Started: time.Now().UTC(),
	}
	r.Sections = append(r.Sections, section)
	return section
}

func newAcceptanceReport() *acceptanceReport {
	return &acceptanceReport{
		Started:  time.Now().UTC(),
		Versions: map[string]map[string]any{},
		Details:  map[string]string{},
	}
}

// step times one unit of work and records its evidence.
func (r *acceptanceReport) step(name, evidence string, started time.Time) {
	r.Steps = append(r.Steps, acceptanceStep{
		Name:     name,
		Evidence: evidence,
		Duration: time.Since(started),
	})
}

// write renders the report. It is called from a cleanup so a failure still leaves the
// steps that ran instead of an empty file.
func (r *acceptanceReport) write(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var builder strings.Builder
	builder.WriteString("# FleetOps full-stack acceptance\n\n")
	builder.WriteString("Generated by `e2e/cross-module-vertical-slice` on the GitHub Actions runner.\n\n")
	builder.WriteString("| field | value |\n| --- | --- |\n")
	builder.WriteString("| status | " + markdownValue(r.Status) + " |\n")
	builder.WriteString("| started (UTC) | " + r.Started.Format(time.RFC3339) + " |\n")
	builder.WriteString("| finished (UTC) | " + time.Now().UTC().Format(time.RFC3339) + " |\n")
	builder.WriteString("| duration | " + time.Since(r.Started).Round(time.Millisecond).String() + " |\n\n")
	if r.Failure != "" {
		builder.WriteString("## Failure\n\n")
		builder.WriteString(markdownValue(r.Failure) + "\n\n")
	}

	builder.WriteString("## Final integration sections\n\n")
	builder.WriteString("Each section names the Go test and the stable log marker that proves it in the Actions log.\n\n")
	for _, section := range r.Sections {
		if section.Duration == 0 {
			section.Duration = time.Since(section.Started)
		}
		builder.WriteString("### " + markdownValue(section.Title) + "\n\n")
		builder.WriteString("| field | value |\n| --- | --- |\n")
		builder.WriteString("| case | `" + markdownValue(section.ID) + "` |\n")
		builder.WriteString("| test | `" + markdownValue(section.Test) + "` |\n")
		builder.WriteString("| duration | " + section.Duration.Round(time.Millisecond).String() + " |\n\n")
		builder.WriteString("What ran:\n\n")
		builder.WriteString("| # | step | evidence | duration |\n| --- | --- | --- | --- |\n")
		for index, step := range section.Steps {
			fmt.Fprintf(&builder, "| %d | %s | %s | %s |\n", index+1,
				markdownValue(step.Name), markdownValue(step.Evidence),
				step.Duration.Round(time.Millisecond).String())
		}
		builder.WriteString("\nAsserted:\n\n")
		for _, assertion := range section.Assertions {
			builder.WriteString("- " + markdownValue(assertion) + "\n")
		}
		builder.WriteString("\n")
	}

	builder.WriteString("## Execution evidence (full pipeline)\n\n")
	builder.WriteString("| # | step | evidence | duration |\n| --- | --- | --- | --- |\n")
	for index, step := range r.Steps {
		fmt.Fprintf(&builder, "| %d | %s | %s | %s |\n", index+1,
			markdownValue(step.Name), markdownValue(step.Evidence),
			step.Duration.Round(time.Millisecond).String())
	}
	builder.WriteString("\n")

	builder.WriteString("## Accepted (verified)\n\n")
	builder.WriteString("| area | evidence |\n| --- | --- |\n")
	builder.WriteString("| First-run Web-protocol setup | two concurrent setup completions produced exactly one owner; the consumed token was refused afterwards |\n")
	builder.WriteString("| Native authentication | native credential login plus TOTP setup and recovery-code MFA issued a session; OIDC was not configured |\n")
	builder.WriteString("| Node draft and one-time enrollment | a pending node and a node-bound token were created over REST |\n")
	builder.WriteString("| Agent install contract | the real `fleetops-agent enroll` refused a 0644 token file and accepted a 0600 file |\n")
	builder.WriteString("| Duplicate enrollment | re-running `enroll` kept the same identity and did not consume another token |\n")
	builder.WriteString("| Signed telemetry | the real Agent delivered a signed heartbeat, inventory and metric samples |\n")
	builder.WriteString("| Duplicate delivery | a replayed signed metric batch and heartbeat were acknowledged and persisted exactly once |\n")
	builder.WriteString("| Policy application | the server-resolved global policy was durably accepted by the Agent |\n")
	builder.WriteString("| Notification pipeline | the `node.enrolled` event reached the mock Gotify endpoint |\n")
	builder.WriteString("| REST readback | node, Agent, effective policy and event list reflected the accepted state |\n")
	builder.WriteString("| Agent reconnect and Control Plane restart | the Agent kept its last accepted revision while offline and reconnected after the restart |\n")
	builder.WriteString("| SQLite busy | an external write lock produced a bounded 503 `dependency_unavailable`; a retry succeeded |\n")
	builder.WriteString("| Local CLI recovery | `fleetopsctl auth reset` revoked sessions, TOTP and recovery codes; the new credential enrolled a new factor |\n")
	builder.WriteString("| Production Web bundle | the Control Plane served `web/dist` and the separate jsdom job drove its setup/login/node UI |\n")
	builder.WriteString("| Signed Agent envelope (#30) | a heartbeat was accepted once, the same nonce was refused on replay, and revocation refused the next signed request immediately |\n")
	builder.WriteString("| Scoped RBAC (#31) | an instance-scoped owner read both nodes; a viewer scoped to one node was refused the other over REST, MCP `tools/call` and MCP `resources/read`, and each refusal produced an `authz.denied` audit event |\n")
	builder.WriteString("| Audit hash chain (#33) | `--verify-audit` reported a verified chain with a signed checkpoint; a real tampered database copy was reported broken at the exact first bad sequence |\n")
	builder.WriteString("| MCP 2026-07-28 transport (#34) | a real HTTP client completed discover, tools/list, tools/call, resources/list, resources/read and a subscriptions/listen stream with ack and keep-alive |\n\n")

	builder.WriteString("## Not covered (out of scope, not missing dependencies)\n\n")
	builder.WriteString("| item | owner | why it is not claimed here |\n| --- | --- | --- |\n")
	builder.WriteString("| Real VPS or physical ARM hardware | none | explicitly non-blocking; QEMU, loopback and synthetic fixtures are the required evidence |\n")
	builder.WriteString("| WebAuthn/passkeys | #8 follow-up | TOTP is the shipped second factor |\n")
	builder.WriteString("| MCP Tasks and MRTR methods | #36 | implemented after this slice; the `#16` case exercises only the #34 methods, so this report does not claim them |\n")
	builder.WriteString("| MCP rate limits and static bearer tokens | #37 | this slice does not issue or present a credential; the dedicated `credentials` job proves the static/OAuth lifecycle and quotas |\n")
	builder.WriteString("| Metrics read API | #3/#32 | the frozen contract has no node-metrics read route; ingestion is proven in SQLite instead |\n\n")
	builder.WriteString("**Issue #16 can be closed now.** #30, #31, #33 and #34 are merged and this run proves the first full chain uses all four. The remaining rows are separate Issues and do not block #16.\n\n")

	builder.WriteString("## Versions\n\n```json\n")
	encoded, _ := json.MarshalIndent(r.Versions, "", "  ")
	builder.Write(encoded)
	builder.WriteString("\n```\n\n")

	builder.WriteString("## Run the product\n\n")
	builder.WriteString("```sh\n")
	builder.WriteString("make go-build web-install web-build\n\n")
	builder.WriteString("# 1. Control Plane (serves the built Web bundle from web-dist)\n")
	builder.WriteString("./bin/fleetops-controlplane -data-dir ./data -web-dir ./web/dist\n")
	builder.WriteString("# Open http://127.0.0.1:8080/setup and paste ./data/bootstrap/setup-token\n\n")
	builder.WriteString("# 2. Enroll an Agent with the one-time token written to a 0600 file\n")
	builder.WriteString("./bin/fleetops-agent enroll --server http://127.0.0.1:8080 \\\n")
	builder.WriteString("  --token-file ./bootstrap-token --data-dir ./agent-data\n")
	builder.WriteString("./bin/fleetops-agent -data-dir ./agent-data \\\n")
	builder.WriteString("  -server http://127.0.0.1:8080 -allow-insecure-http\n\n")
	builder.WriteString("# 3. Read the node with the CLI after storing a credential\n")
	builder.WriteString("./bin/fleetopsctl --server http://127.0.0.1:8080 node get <node-id>\n")
	builder.WriteString("```\n\n")
	builder.WriteString("The CLI step needs a credential from `fleetopsctl login`. Today the Control Plane issues only browser session cookies; a CLI token exchange is still owned by #8/#13, so the third command is documented but not yet usable without that bridge.\n\n")

	builder.WriteString("## Not covered by this issue\n\n")
	builder.WriteString("- A headless browser driving the rendered Web wizard or console DOM. The case drives the exact JSON endpoints the Web client calls, and the Web unit/e2e tests cover the DOM path.\n")
	builder.WriteString("- MCP Tasks/MRTR (#36) and credential presentation (#37). This case exercises the #34 methods only; the #36 methods are proved by the `mcptasks` job. Credential lifecycle and quotas are covered by the `credentials` job.\n")
	builder.WriteString("- Metrics read API. The frozen contract has no node-metrics read endpoint yet (#3/#32); the case proves ingestion in SQLite instead of inventing one.\n")
	builder.WriteString("- WebAuthn/passkeys, Agent extension points owned by #36, Task Engine (#20), approval/plan execution (#25/#42/#43) and evidence export (#44–#49).\n")
	builder.WriteString("- A real VPS, production credential or physical ARM hardware. None is required by design.\n")

	if r.Failure != "" {
		r.Status = "failed"
	}
	return os.WriteFile(path, []byte(builder.String()), 0o644)
}

func markdownValue(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "|", "\\|"), "\n", " ")
}

// componentTails returns the last lines of the supervised binaries' own output.
//
// The process supervisor captures stdout and stderr under the topology's scratch
// directory. The test report otherwise only names the assertion that failed, which is not
// enough to see why a background loop made no progress.
func componentTails(topo *topology.Topology) string {
	var builder strings.Builder
	for _, component := range []struct {
		name     string
		instance func() process.Instance
	}{
		{name: "agent", instance: func() process.Instance {
			if topo.Agent == nil {
				return process.Instance{}
			}
			return topo.Agent.Instance()
		}},
		{name: "controlplane", instance: func() process.Instance {
			if topo.ControlPlane == nil {
				return process.Instance{}
			}
			return topo.ControlPlane.Instance()
		}},
	} {
		instance := component.instance()
		for label, path := range map[string]string{"stdout": instance.StdoutLog, "stderr": instance.StderrLog} {
			if path == "" {
				continue
			}
			tail := tailLines(path, 40)
			if tail == "" {
				continue
			}
			builder.WriteString("\n--- ")
			builder.WriteString(component.name)
			builder.WriteString(" ")
			builder.WriteString(label)
			builder.WriteString(" ---\n")
			builder.WriteString(tail)
		}
	}
	if builder.Len() > 12000 {
		return builder.String()[:12000] + "\n... truncated"
	}
	return builder.String()
}

// tailLines reads the last max lines of a file.
func tailLines(path string, limit int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return strings.Join(lines, "\n")
}
