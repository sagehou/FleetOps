package redaction_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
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

// fakeConn plays one clamd conversation over an in-memory pipe.
type fakeConn struct {
	net.Conn
	reply    string
	written  *strings.Builder
	readOnce bool
}

// newFakeConn builds a connection that answers with one reply.
func newFakeConn(reply string) *fakeConn {
	return &fakeConn{reply: reply, written: &strings.Builder{}}
}

func (f *fakeConn) Write(p []byte) (int, error) {
	f.written.Write(p)
	return len(p), nil
}

func (f *fakeConn) Read(p []byte) (int, error) {
	if f.readOnce {
		return 0, net.ErrClosed
	}
	f.readOnce = true
	copy(p, []byte(f.reply+"\x00"))
	return len(f.reply) + 1, nil
}

func (f *fakeConn) SetDeadline(time.Time) error { return nil }

func (f *fakeConn) Close() error { return nil }

// TestClamAVAdapterSpeaksTheInstreamFrame proves the adapter sends the fixed protocol frame and
// never interpolates the attachment name into it.
func TestClamAVAdapterSpeaksTheInstreamFrame(t *testing.T) {
	t.Parallel()
	conn := newFakeConn("stream: Eicar-Test-Signature FOUND")
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Timeout: 5 * time.Second,
		Dial:    func(context.Context) (net.Conn, error) { return conn, nil },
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
	frame := conn.written.String()
	if !strings.HasPrefix(frame, "zINSTREAM\x00") {
		t.Fatalf("frame does not start with INSTREAM: %q", frame)
	}
	if strings.Contains(frame, attachment.Path) {
		t.Fatalf("the attachment path reached the protocol frame: %q", frame)
	}
	if !strings.ContainsRune(frame, '\x00') {
		t.Fatal("frame has no terminator")
	}
}

// TestClamAVAdapterReportsProtocolFailure proves a malformed reply is a failed scan, not a pass.
func TestClamAVAdapterReportsProtocolFailure(t *testing.T) {
	t.Parallel()
	conn := newFakeConn("SOMETHING ELSE")
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address: "127.0.0.1:3310",
		Dial:    func(context.Context) (net.Conn, error) { return conn, nil },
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
}

// TestClamAVSignatureStaleness proves an unknown or old signature database is reported stale.
func TestClamAVSignatureStaleness(t *testing.T) {
	t.Parallel()
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		SocketPath: "/run/clamav/clamd.sock",
		Dial:       func(context.Context) (net.Conn, error) { return newFakeConn("OK"), nil },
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
