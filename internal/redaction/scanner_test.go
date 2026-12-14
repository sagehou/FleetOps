package redaction_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Issue #45 scanner contract: explicit states, an outage that blocks export, and a ClamAV adapter
// that speaks a fixed protocol frame.
//
// The ClamAV tests need no real scanner and no installation: a fake `net.Conn` plays clamd, so the
// protocol framing is exercised without a daemon, a socket file or a container.

// fakeScanner returns a canned outcome or error.
type fakeScanner struct {
	name    string
	outcome domain.ScanOutcome
	err     error
	calls   int
	last    redaction.ScanRequest
}

func (f *fakeScanner) Name() string { return f.name }

func (f *fakeScanner) Scan(_ context.Context, request redaction.ScanRequest) (domain.ScanOutcome, error) {
	f.calls++
	f.last = request
	return f.outcome, f.err
}

// cleanOutcome builds a clean report.
func cleanOutcome() domain.ScanOutcome {
	return domain.ScanOutcome{
		Status:           domain.ScanStatusClean,
		Engine:           "clamav",
		EngineVersion:    "1.4.3",
		SignatureVersion: "27000",
		ScannedAt:        pipeAt,
	}
}

// infectedOutcome builds an infected report.
func infectedOutcome() domain.ScanOutcome {
	outcome := cleanOutcome()
	outcome.Status = domain.ScanStatusInfected
	outcome.Detection = "Eicar-Test-Signature"
	outcome.Detail = "a malware signature matched"
	return outcome
}

// textAttachment validates a small text attachment.
func textAttachment(t *testing.T, path string) redaction.ValidatedAttachment {
	t.Helper()
	attachment, err := redaction.ValidateAttachment(redaction.AttachmentInput{
		ID: "att-1", Path: path, DeclaredType: "text/plain", Content: []byte("ordinary text\n"),
	})
	if err != nil {
		t.Fatalf("validate attachment: %v", err)
	}
	return attachment
}

// TestDisabledScannerReportsExplicitly proves the default is an explicit state, not a silent pass.
func TestDisabledScannerReportsExplicitly(t *testing.T) {
	t.Parallel()
	scan, err := redaction.ScanAttachment(context.Background(), nil,
		textAttachment(t, "notes/readme.txt"), contract.ExportFormatStrictRedactedZip, false, pipeAt)
	if err != nil {
		t.Fatalf("disabled scan returned an error: %v", err)
	}
	if scan.Scan.Status != domain.ScanStatusDisabled {
		t.Fatalf("status = %q, want disabled", scan.Scan.Status)
	}
	if scan.Scan.Engine != "none" || scan.Scan.SignatureVersion != "" {
		t.Fatalf("disabled report names an engine or signature database: %+v", scan.Scan)
	}
	if scan.Status != contract.ManifestEntryStatusExcluded {
		t.Fatalf("disabled attachment status = %q, want excluded from the ordinary ZIP", scan.Status)
	}
	// The AES format with explicit confirmation admits the file and still calls it unscanned.
	aes, err := redaction.ScanAttachment(context.Background(), nil,
		textAttachment(t, "notes/readme.txt"), contract.ExportFormatAES256Zip, true, pipeAt)
	if err != nil {
		t.Fatalf("disabled AES scan returned an error: %v", err)
	}
	if aes.Status != contract.ManifestEntryStatusUnscanned {
		t.Fatalf("disabled AES status = %q, want unscanned", aes.Status)
	}
}

// TestScannerUnavailableRefusesExport proves an outage is an error, not a status that packages.
func TestScannerUnavailableRefusesExport(t *testing.T) {
	t.Parallel()
	scanner := &fakeScanner{name: "clamav", err: errors.New("connection refused")}
	_, err := redaction.ScanAttachment(context.Background(), scanner,
		textAttachment(t, "notes/readme.txt"), contract.ExportFormatAES256Zip, true, pipeAt)
	if !errors.Is(err, domain.ErrScanUnavailable) {
		t.Fatalf("unavailable error = %v, want ErrScanUnavailable", err)
	}
	if scanner.calls != 1 {
		t.Fatalf("scanner calls = %d, want 1", scanner.calls)
	}
}

// TestScannerFailureAndTimeoutAreNotClean proves a classified failure never becomes a clean pass.
func TestScannerFailureAndTimeoutAreNotClean(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		outcome domain.ScanOutcome
		err     error
		want    domain.ScanStatus
	}{
		{
			name: "reported failure",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusFailed, Engine: "clamav", Detail: "engine error", ScannedAt: pipeAt,
			},
			want: domain.ScanStatusFailed,
		},
		{
			name: "classified scan failure error",
			err:  redaction.ErrScanFailed,
			want: domain.ScanStatusFailed,
		},
		{
			name: "reported timeout",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusTimeout, Engine: "clamav", Detail: "deadline", ScannedAt: pipeAt,
			},
			want: domain.ScanStatusTimeout,
		},
		{
			name: "an incoherent clean report is unavailable, never clean",
			outcome: domain.ScanOutcome{
				Status: domain.ScanStatusClean, Engine: "clamav", ScannedAt: pipeAt,
			},
			want: domain.ScanStatusUnavailable,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			scanner := &fakeScanner{name: "clamav", outcome: testCase.outcome, err: testCase.err}
			scan, err := redaction.ScanAttachment(context.Background(), scanner,
				textAttachment(t, "notes/readme.txt"), contract.ExportFormatStrictRedactedZip, false, pipeAt)
			if testCase.want == domain.ScanStatusUnavailable {
				if !errors.Is(err, domain.ErrScanUnavailable) {
					t.Fatalf("error = %v, want ErrScanUnavailable for an incoherent clean report", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if scan.Scan.Status != testCase.want {
				t.Fatalf("status = %q, want %q", scan.Scan.Status, testCase.want)
			}
			if scan.Scan.Status == domain.ScanStatusClean {
				t.Fatal("a non-clean case was reported clean")
			}
			if scan.Status != contract.ManifestEntryStatusExcluded {
				t.Fatalf("status = %q, want excluded", scan.Status)
			}
		})
	}
}

// TestScannerInfectedIsQuarantined proves a hit is a quarantine, not an exclusion.
func TestScannerInfectedIsQuarantined(t *testing.T) {
	t.Parallel()
	scanner := &fakeScanner{name: "clamav", outcome: infectedOutcome()}
	scan, err := redaction.ScanAttachment(context.Background(), scanner,
		textAttachment(t, "notes/eicar.txt"), contract.ExportFormatAES256Zip, true, pipeAt)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if scan.Status != contract.ManifestEntryStatusQuarantined {
		t.Fatalf("status = %q, want quarantined", scan.Status)
	}
	if scan.Scan.Detection != "Eicar-Test-Signature" {
		t.Fatalf("detection = %q", scan.Scan.Detection)
	}
	if err := scan.Validate(); err != nil {
		t.Fatalf("infected scan result is invalid: %v", err)
	}
}

// fakeClamd is an in-memory clamd: it records what was sent and answers INSTREAM and VERSION.
//
// It is stateful on purpose. A real clamd's VERSION changes when an operator reloads the signature
// database, and the false-positive release path depends on observing that change, so the fake can be
// told to start reporting a new database without being rebuilt.
type fakeClamd struct {
	mu sync.Mutex
	// scanReplies is consumed one per INSTREAM; the last one repeats.
	scanReplies []string
	// engineVersion and signatureVersion are what VERSION reports.
	engineVersion    string
	signatureVersion string
	signatureDate    string
	// versionReplies overrides VERSION replies in order; an entry of "" means an unusable reply.
	versionReplies []string
	// frames records every command sent.
	frames []string
}

func newFakeClamd(scanReplies ...string) *fakeClamd {
	if len(scanReplies) == 0 {
		scanReplies = []string{"stream: OK"}
	}
	return &fakeClamd{
		scanReplies:      scanReplies,
		engineVersion:    "1.4.3",
		signatureVersion: "27000",
		signatureDate:    "14 Dec 2026",
	}
}

// version returns the reply VERSION should send next.
func (f *fakeClamd) version() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.versionReplies) > 0 {
		reply := f.versionReplies[0]
		if len(f.versionReplies) > 1 {
			f.versionReplies = f.versionReplies[1:]
		}
		if reply == "" {
			return "SOMETHING ELSE"
		}
		return reply
	}
	line := "ClamAV " + f.engineVersion + "/" + f.signatureVersion
	if f.signatureDate != "" {
		line += "/" + f.signatureDate
	}
	return line
}

// reloadDatabase makes subsequent VERSION replies name a newer signature database.
func (f *fakeClamd) reloadDatabase(engine, signatures, date string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.engineVersion = engine
	f.signatureVersion = signatures
	f.signatureDate = date
}

// nextScan returns the reply for one INSTREAM.
func (f *fakeClamd) nextScan() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := f.scanReplies[0]
	if len(f.scanReplies) > 1 {
		f.scanReplies = f.scanReplies[1:]
	}
	return reply
}

// sent returns every recorded command.
func (f *fakeClamd) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.frames...)
}

// versionQueries counts VERSION commands, which is how a cache test observes a re-query.
func (f *fakeClamd) versionQueries() int {
	count := 0
	for _, frame := range f.sent() {
		if strings.HasPrefix(frame, "zVERSION") {
			count++
		}
	}
	return count
}

// conn builds one connection to the fake daemon.
func (f *fakeClamd) conn() net.Conn { return &fakeConn{daemon: f} }

// dialler adapts the fake to ClamAVConfig.Dial.
func (f *fakeClamd) dialler() func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) { return f.conn(), nil }
}

// fakeConn plays one clamd conversation over an in-memory pipe.
//
// Each Write is buffered, and a Read answers the pending command: the INSTREAM reply once the
// zero-length terminator arrived, or the VERSION reply for `zVERSION`. That is enough to drive the
// adapter's real framing without a daemon.
type fakeConn struct {
	net.Conn
	daemon  *fakeClamd
	pending strings.Builder
	reply   string
	// served marks that the pending reply was already handed out.
	served bool
}

func (f *fakeConn) Write(p []byte) (int, error) {
	f.pending.Write(p)
	f.reply, f.served = f.resolve(f.pending.String())
	return len(p), nil
}

// resolve decides which reply the buffered command deserves.
func (f *fakeConn) resolve(command string) (string, bool) {
	switch {
	case strings.HasPrefix(command, "zVERSION"):
		return f.daemon.version(), false
	case strings.HasPrefix(command, "zINSTREAM"):
		// The frame ends with a zero-length chunk, which is four NUL bytes.
		if strings.HasSuffix(command, "\x00\x00\x00\x00") || strings.HasSuffix(command, "\x00\x00\x00\x00\x00") {
			return f.daemon.nextScan(), false
		}
		return "", true
	default:
		return "ERROR unknown command", false
	}
}

func (f *fakeConn) Read(p []byte) (int, error) {
	if f.served {
		return 0, net.ErrClosed
	}
	f.served = true
	f.daemon.mu.Lock()
	f.daemon.frames = append(f.daemon.frames, summarizeCommand(f.pending.String()))
	f.daemon.mu.Unlock()
	payload := append([]byte(f.reply), 0)
	copy(p, payload)
	return len(payload), nil
}

// summarizeCommand keeps the command verb and drops the streamed bytes, so a test can assert on the
// protocol without holding attachment content in a recorded frame.
func summarizeCommand(command string) string {
	if index := strings.IndexByte(command, 0); index >= 0 {
		return command[:index+1]
	}
	return command
}

func (f *fakeConn) SetDeadline(time.Time) error { return nil }

func (f *fakeConn) Close() error { return nil }

// TestClamAVAdapterSpeaksTheInstreamFrame proves the adapter sends the fixed protocol frame and
// never interpolates the attachment name into it.
func TestClamAVAdapterSpeaksTheInstreamFrame(t *testing.T) {
	t.Parallel()
	daemon := newFakeClamd("stream: Eicar-Test-Signature FOUND")
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Timeout: 5 * time.Second,
		Dial:    daemon.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	attachment := textAttachment(t, "notes/eicar.txt")
	outcome, err := scanner.Scan(context.Background(), redaction.ScanRequest{
		Path:         attachment.Path,
		DeclaredType: attachment.DeclaredType,
		DetectedType: attachment.DetectedType,
		Content:      attachment.Content,
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if outcome.Status != domain.ScanStatusInfected {
		t.Fatalf("status = %q, want infected", outcome.Status)
	}
	if outcome.Detection != "Eicar-Test-Signature" {
		t.Fatalf("detection = %q", outcome.Detection)
	}
	// A hit is recorded with the signature database that produced it, so the quarantine row has the
	// version a later release compares against.
	if outcome.SignatureVersion != "27000" {
		t.Fatalf("signature version = %q, want the database that flagged the file", outcome.SignatureVersion)
	}
	if outcome.EngineVersion != "1.4.3" {
		t.Fatalf("engine version = %q, want the engine that ran", outcome.EngineVersion)
	}
	frames := daemon.sent()
	if len(frames) == 0 || !strings.HasPrefix(frames[0], "zINSTREAM") {
		t.Fatalf("frames do not start with INSTREAM: %v", frames)
	}
	for _, frame := range frames {
		if strings.Contains(frame, attachment.Path) {
			t.Fatalf("the attachment path reached the protocol frame: %q", frame)
		}
	}
}

// TestClamAVAdapterRefusesAHitWithoutASignatureVersion proves a detection that cannot name the
// database that made it is refused, so it cannot fail later when the quarantine row is written.
func TestClamAVAdapterRefusesAHitWithoutASignatureVersion(t *testing.T) {
	t.Parallel()
	daemon := newFakeClamd("stream: Eicar-Test-Signature FOUND")
	// VERSION answers with something that carries no signature version.
	daemon.versionReplies = []string{"ClamAV 1.4.3"}
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial:    daemon.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	outcome, err := scanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("eicar")})
	if !errors.Is(err, redaction.ErrScanFailed) {
		t.Fatalf("hit without a version error = %v, want ErrScanFailed", err)
	}
	if outcome.SignatureVersion != "" {
		t.Fatalf("an outcome was returned despite the refusal: %+v", outcome)
	}
}

// TestClamAVAdapterRefreshVersionDetectsAnUpdatedDatabase proves the adapter no longer pins a
// signature version for the process lifetime: a reloaded database is visible after the cache
// expires, after an explicit refresh, and on a scan that asks for the current version.
func TestClamAVAdapterRefreshVersionDetectsAnUpdatedDatabase(t *testing.T) {
	t.Parallel()
	daemon := newFakeClamd("stream: OK")
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address:         "127.0.0.1:3310",
		VersionCacheTTL: time.Minute,
		Dial:            daemon.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	first, err := scanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("ordinary text")})
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if first.SignatureVersion != "27000" {
		t.Fatalf("first version = %q, want 27000", first.SignatureVersion)
	}
	// Cached: a second scan inside the TTL does not query VERSION again.
	if _, err := scanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("ordinary text")}); err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if queries := daemon.versionQueries(); queries != 1 {
		t.Fatalf("VERSION queries = %d, want 1 while the cache is fresh", queries)
	}

	// The operator reloads the signature database. The explicit refresh must see it even though the
	// TTL has not expired.
	daemon.reloadDatabase("1.4.3", "27001", "15 Dec 2026")
	if refreshed := scanner.RefreshVersion(context.Background()); refreshed != "27001" {
		t.Fatalf("RefreshVersion = %q, want the reloaded database 27001", refreshed)
	}
	if queries := daemon.versionQueries(); queries != 2 {
		t.Fatalf("VERSION queries = %d, want 2 after a refresh", queries)
	}
	after, err := scanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("ordinary text")})
	if err != nil {
		t.Fatalf("scan after refresh: %v", err)
	}
	if after.SignatureVersion != "27001" {
		t.Fatalf("version after refresh = %q, want 27001", after.SignatureVersion)
	}

	// A database reloaded again becomes visible once the TTL expires, without an explicit refresh.
	// The clock is a config hook, so the test advances it instead of sleeping.
	clock := &testClock{now: time.Now().UTC()}
	expiring, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address:         "127.0.0.1:3310",
		VersionCacheTTL: 10 * time.Minute,
		Dial:            daemon.dialler(),
		Now:             clock.Now,
	})
	if err != nil {
		t.Fatalf("new expiring scanner: %v", err)
	}
	daemon.reloadDatabase("1.4.4", "27002", "16 Dec 2026")
	beforeExpiry, err := expiring.Scan(context.Background(), redaction.ScanRequest{Content: []byte("ordinary text")})
	if err != nil {
		t.Fatalf("scan before expiry: %v", err)
	}
	if beforeExpiry.SignatureVersion != "27002" {
		t.Fatalf("expiring first version = %q, want 27002", beforeExpiry.SignatureVersion)
	}
	daemon.reloadDatabase("1.4.4", "27003", "17 Dec 2026")
	clock.advance(11 * time.Minute)
	afterExpiry, err := expiring.Scan(context.Background(), redaction.ScanRequest{Content: []byte("ordinary text")})
	if err != nil {
		t.Fatalf("scan after expiry: %v", err)
	}
	if afterExpiry.SignatureVersion != "27003" {
		t.Fatalf("version after TTL expiry = %q, want 27003", afterExpiry.SignatureVersion)
	}
}

// testClock is a clock a test can advance without sleeping.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

// TestClamAVAdapterReportsProtocolFailure proves a malformed reply is a failed scan, not a pass.
func TestClamAVAdapterReportsProtocolFailure(t *testing.T) {
	t.Parallel()
	daemon := newFakeClamd()
	daemon.scanReplies = []string{"SOMETHING ELSE"}
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial:    daemon.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	_, err = scanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("text")})
	if !errors.Is(err, redaction.ErrScanFailed) {
		t.Fatalf("protocol error = %v, want ErrScanFailed", err)
	}
	if redaction.ScanStatusOf(err) != domain.ScanStatusFailed {
		t.Fatalf("status = %q, want failed", redaction.ScanStatusOf(err))
	}
}

// TestClamAVAdapterUnreachableIsUnavailable proves a dial failure blocks export.
func TestClamAVAdapterUnreachableIsUnavailable(t *testing.T) {
	t.Parallel()
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial: func(context.Context) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	_, err = scanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("text")})
	if !errors.Is(err, domain.ErrScanUnavailable) {
		t.Fatalf("dial error = %v, want ErrScanUnavailable", err)
	}
}

// TestClamAVAdapterRequiresAnExplicitRemoteAddress proves a non-loopback address is refused.
func TestClamAVAdapterRequiresAnExplicitRemoteAddress(t *testing.T) {
	t.Parallel()
	if _, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{Address: "203.0.113.7:3310"}); err == nil {
		t.Fatal("a remote scanner address was accepted without --clamav-allow-remote")
	}
	if _, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "203.0.113.7:3310", AllowRemote: true,
	}); err != nil {
		t.Fatalf("explicit remote address refused: %v", err)
	}
	if _, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{}); err == nil {
		t.Fatal("a scanner without an endpoint was accepted")
	}
	if _, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		SocketPath: "/run/clamav/clamd.sock", Address: "127.0.0.1:3310",
	}); err == nil {
		t.Fatal("a scanner with both endpoints was accepted")
	}
	if _, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310", VersionCacheTTL: -time.Second,
	}); err == nil {
		t.Fatal("a negative version cache TTL was accepted")
	}
}

// TestClamAVSignatureStaleness proves an unknown or old signature database is reported stale.
func TestClamAVSignatureStaleness(t *testing.T) {
	t.Parallel()
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		SocketPath: "/run/clamav/clamd.sock",
		Dial:       newFakeClamd().dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	if !scanner.SignatureStale(context.Background(), time.Time{}, pipeAt) {
		t.Fatal("an unknown signature date must be reported stale")
	}
	if scanner.SignatureStale(context.Background(), pipeAt.Add(-time.Hour), pipeAt) {
		t.Fatal("a one-hour-old signature database was reported stale")
	}
	if !scanner.SignatureStale(context.Background(), pipeAt.Add(-30*24*time.Hour), pipeAt) {
		t.Fatal("a 30-day-old signature database was not reported stale")
	}
}

// TestClamAVScanRecordsTheSignatureDate proves the staleness bound is applied in the scan flow, not
// only by a direct call: the record carries the database date and the stale flag.
func TestClamAVScanRecordsTheSignatureDate(t *testing.T) {
	t.Parallel()
	// A fresh database is not stale.
	fresh := newFakeClamd("stream: OK")
	fresh.signatureDate = time.Now().UTC().Add(-time.Hour).Format("02 Jan 2006")
	freshScanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial:    fresh.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	freshOutcome, err := freshScanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("text")})
	if err != nil {
		t.Fatalf("fresh scan: %v", err)
	}
	if freshOutcome.SignatureDate == nil || freshOutcome.SignatureDate.IsZero() {
		t.Fatalf("the scan did not record the signature date: %+v", freshOutcome)
	}
	if freshOutcome.SignatureStale {
		t.Fatalf("a one-hour-old database was reported stale: %+v", freshOutcome)
	}

	// An old database is recorded stale, in the same scan report.
	old := newFakeClamd("stream: OK")
	old.signatureDate = time.Now().UTC().Add(-30 * 24 * time.Hour).Format("02 Jan 2006")
	oldScanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial:    old.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	oldOutcome, err := oldScanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("text")})
	if err != nil {
		t.Fatalf("old scan: %v", err)
	}
	if !oldOutcome.SignatureStale {
		t.Fatalf("a 30-day-old database was not flagged stale in the scan report: %+v", oldOutcome)
	}
	if err := oldOutcome.Validate(); err != nil {
		t.Fatalf("a stale report is not a valid report: %v", err)
	}

	// An unparsable date is unknown, and an unknown date is stale rather than fresh.
	undated := newFakeClamd("stream: OK")
	undated.signatureDate = ""
	undatedScanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial:    undated.dialler(),
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	undatedOutcome, err := undatedScanner.Scan(context.Background(), redaction.ScanRequest{Content: []byte("text")})
	if err != nil {
		t.Fatalf("undated scan: %v", err)
	}
	if undatedOutcome.SignatureDate != nil {
		t.Fatalf("an absent date was recorded as %v", undatedOutcome.SignatureDate)
	}
	if !undatedOutcome.SignatureStale {
		t.Fatal("a database with no date must be reported stale")
	}
}

// timeoutConn makes every read fail with a net.Error timeout after the deadline.
type timeoutConn struct {
	net.Conn
	written strings.Builder
}

func (c *timeoutConn) Write(p []byte) (int, error) { return c.written.Write(p) }

func (c *timeoutConn) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

func (c *timeoutConn) SetDeadline(time.Time) error { return nil }

func (c *timeoutConn) Close() error { return nil }

// TestClamAVTimeoutIsReportedAsTimeout proves a slow scan is a timeout, not an outage.
func TestClamAVTimeoutIsReportedAsTimeout(t *testing.T) {
	t.Parallel()
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Timeout: time.Second,
		Dial:    func(context.Context) (net.Conn, error) { return &timeoutConn{}, nil },
	})
	if err != nil {
		t.Fatalf("new scanner: %v", err)
	}
	scan, err := redaction.ScanAttachment(context.Background(), scanner,
		textAttachment(t, "notes/readme.txt"), contract.ExportFormatStrictRedactedZip, false, pipeAt)
	if err != nil {
		t.Fatalf("a timeout must not fail the attachment path: %v", err)
	}
	if scan.Scan.Status != domain.ScanStatusTimeout {
		t.Fatalf("status = %q, want timeout", scan.Scan.Status)
	}
	if scan.Status != contract.ManifestEntryStatusExcluded {
		t.Fatalf("decision = %q, want excluded", scan.Status)
	}
	// Crucially, a timeout is not a dependency outage: the export may continue without the file.
	if errors.Is(err, domain.ErrScanUnavailable) {
		t.Fatal("a timeout was reported as unavailable")
	}
}

// TestScanStatusOfDistinguishesTimeout proves the helper keeps the three failure kinds apart.
func TestScanStatusOfDistinguishesTimeout(t *testing.T) {
	t.Parallel()
	if got := redaction.ScanStatusOf(redaction.ErrScanTimeout); got != domain.ScanStatusTimeout {
		t.Fatalf("timeout error mapped to %q", got)
	}
	if got := redaction.ScanStatusOf(redaction.ErrScanFailed); got != domain.ScanStatusFailed {
		t.Fatalf("failure error mapped to %q", got)
	}
	if got := redaction.ScanStatusOf(errors.New("connection refused")); got != domain.ScanStatusUnavailable {
		t.Fatalf("unclassified error mapped to %q", got)
	}
	if got := redaction.ScanStatusOf(context.DeadlineExceeded); got != domain.ScanStatusUnavailable {
		t.Fatalf("a bare deadline mapped to %q; only the adapter's classified timeout counts", got)
	}
}
