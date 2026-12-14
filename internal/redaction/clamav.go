package redaction

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// The optional ClamAV adapter.
//
// ClamAV is disabled by default. When it is configured, the adapter speaks clamd's INSTREAM
// protocol over a Unix socket or a loopback TCP address. The protocol is a fixed frame format, not
// a shell command: no argv is built from a filename, so an attachment name cannot become an
// argument to another process.
//
// Every failure has a distinct state, because the difference is what decides whether an export may
// proceed:
//
//	connect/reset      -> unavailable (blocks export)
//	deadline exceeded  -> timeout (unscanned; excluded from the ordinary ZIP)
//	malformed reply    -> failed (unscanned; excluded)
//	FOUND              -> infected (quarantined)
//	OK                 -> clean
//
// The adapter never retries. A scanner that is flaky has to be visible as flaky; retrying inside
// the scan would hide the outage that the export decision depends on.

// ClamAVConfig configures the adapter.
type ClamAVConfig struct {
	// SocketPath is a clamd Unix socket. Exactly one of SocketPath and Address is used.
	SocketPath string
	// Address is a host:port clamd TCP address. It is expected to be loopback; see AllowRemote.
	Address string
	// AllowRemote admits a non-loopback TCP address. It exists for a container network and is
	// refused by default: forwarding an attachment over a network is an operator decision.
	AllowRemote bool
	// Timeout bounds one scan attempt. Zero uses DefaultClamAVTimeout.
	Timeout time.Duration
	// MaxBytes refuses to stream a larger attachment. Zero uses the per-file attachment bound.
	MaxBytes int64
	// SignatureStaleAfter marks a signature database older than this as stale in the report.
	// Zero uses 7 days.
	SignatureStaleAfter time.Duration
	// Dial overrides the connection for tests. It receives the resolved address.
	Dial func(ctx context.Context) (net.Conn, error)
}

// DefaultClamAVTimeout bounds one inline scan.
const DefaultClamAVTimeout = 30 * time.Second

// DefaultSignatureStaleAfter is how old a signature database may be before it is reported stale.
const DefaultSignatureStaleAfter = 7 * 24 * time.Hour

// ClamAVScanner is the clamd-backed scanner.
type ClamAVScanner struct {
	network    string
	address    string
	timeout    time.Duration
	maxSize    int64
	staleAfter time.Duration
	dial       func(ctx context.Context) (net.Conn, error)
	// versionMu guards the lazily cached VERSION reply: one scanner instance is shared by every
	// preparation, so the cache must be safe under concurrent scans.
	versionMu sync.Mutex
	version   *engineVersion
}

// engineVersion caches the most recent VERSION reply.
type engineVersion struct {
	version string
	at      time.Time
}

// NewClamAVScanner validates a configuration.
func NewClamAVScanner(config ClamAVConfig) (*ClamAVScanner, error) {
	if (strings.TrimSpace(config.SocketPath) == "") == (strings.TrimSpace(config.Address) == "") {
		return nil, errors.New("exactly one of the ClamAV socket path and address is required")
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = DefaultClamAVTimeout
	}
	if timeout < time.Second || timeout > 5*time.Minute {
		return nil, fmt.Errorf("ClamAV timeout is outside [1s, 5m]: %s", timeout)
	}
	maxSize := config.MaxBytes
	if maxSize <= 0 {
		maxSize = MaxAttachmentBytes
	}
	if maxSize > MaxAttachmentBytes {
		return nil, fmt.Errorf("ClamAV byte bound %d exceeds the per-file attachment limit %d",
			maxSize, MaxAttachmentBytes)
	}
	staleAfter := config.SignatureStaleAfter
	if staleAfter <= 0 {
		staleAfter = DefaultSignatureStaleAfter
	}
	scanner := &ClamAVScanner{timeout: timeout, maxSize: maxSize, staleAfter: staleAfter}
	switch {
	case config.SocketPath != "":
		scanner.network = "unix"
		scanner.address = config.SocketPath
	default:
		address := strings.TrimSpace(config.Address)
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("ClamAV address must be host:port: %w", err)
		}
		if !config.AllowRemote {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("ClamAV address %q is not loopback; "+
					"a network scanner must be enabled explicitly", address)
			}
		}
		scanner.network = "tcp"
		scanner.address = address
	}
	if config.Dial != nil {
		scanner.dial = config.Dial
	} else {
		dialer := &net.Dialer{}
		scanner.dial = func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, scanner.network, scanner.address)
		}
	}
	return scanner, nil
}

// Name implements Scanner.
func (s *ClamAVScanner) Name() string { return "clamav" }

// Scan implements Scanner using clamd's INSTREAM command.
func (s *ClamAVScanner) Scan(ctx context.Context, request ScanRequest) (domain.ScanOutcome, error) {
	now := time.Now().UTC()
	if int64(len(request.Content)) > s.maxSize {
		// The size is checked before the connection: streaming a large attachment to a scanner is
		// the cost the bound exists to avoid.
		return domain.ScanOutcome{
			Status:    domain.ScanStatusUnscanned,
			Engine:    s.Name(),
			Detail:    "the attachment exceeds the scanner's size bound",
			ScannedAt: now,
		}, nil
	}
	scanCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := s.dial(scanCtx)
	if err != nil {
		return domain.ScanOutcome{}, fmt.Errorf("%w: %w", domain.ErrScanUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := scanCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return domain.ScanOutcome{}, fmt.Errorf("%w: %w", domain.ErrScanUnavailable, err)
		}
	}
	reply, err := s.stream(conn, request.Content)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
			return domain.ScanOutcome{
				Status:    domain.ScanStatusTimeout,
				Engine:    s.Name(),
				Detail:    "the scan exceeded its deadline",
				ScannedAt: now,
			}, errors.New("scan timed out: " + err.Error())
		case errors.Is(err, errScanProtocol):
			return domain.ScanOutcome{}, fmt.Errorf("%w: %w", ErrScanFailed, err)
		default:
			return domain.ScanOutcome{}, fmt.Errorf("%w: %w", domain.ErrScanUnavailable, err)
		}
	}
	engine := s.Name()
	signatureVersion := s.cachedSignatureVersion()
	outcome := domain.ScanOutcome{
		Status:           domain.ScanStatusClean,
		Engine:           engine,
		SignatureVersion: signatureVersion,
		ScannedAt:        now,
	}
	switch {
	case strings.HasSuffix(reply, "OK"):
		if outcome.SignatureVersion == "" {
			// A clean result must name the signature database it used. Without a VERSION reply the
			// scan cannot be described as clean, so it is reported as failed rather than passed.
			return domain.ScanOutcome{}, fmt.Errorf("%w: clamd did not report a signature version",
				ErrScanFailed)
		}
		return outcome, nil
	case strings.Contains(reply, "FOUND"):
		detection := detectionFromReply(reply)
		return domain.ScanOutcome{
			Status:           domain.ScanStatusInfected,
			Engine:           engine,
			SignatureVersion: outcome.SignatureVersion,
			Detection:        detection,
			Detail:           "a malware signature matched",
			ScannedAt:        now,
		}, nil
	case strings.HasPrefix(reply, "ERROR"):
		return domain.ScanOutcome{}, fmt.Errorf("%w: %s", ErrScanFailed, reply)
	default:
		return domain.ScanOutcome{}, fmt.Errorf("%w: %w: unexpected clamd reply %q",
			ErrScanFailed, errScanProtocol, reply)
	}
}

// errScanProtocol reports a reply that is not part of the protocol.
var errScanProtocol = errors.New("unexpected scanner reply")

// stream sends one INSTREAM frame and reads the single-line reply.
//
// The frame is `zINSTREAM\0` followed by length-prefixed chunks and a zero-length terminator. The
// payload is never interpolated into a command, so a filename or a NUL byte inside the content
// cannot change the request.
func (s *ClamAVScanner) stream(conn net.Conn, content []byte) (string, error) {
	var request strings.Builder
	request.WriteString("zINSTREAM\x00")
	writer := bufio.NewWriter(conn)
	if _, err := writer.WriteString(request.String()); err != nil {
		return "", err
	}
	const chunkSize = 32 << 10
	for offset := 0; offset < len(content); offset += chunkSize {
		end := offset + chunkSize
		if end > len(content) {
			end = len(content)
		}
		chunk := content[offset:end]
		if err := writeLength(writer, len(chunk)); err != nil {
			return "", err
		}
		if _, err := writer.Write(chunk); err != nil {
			return "", err
		}
	}
	if err := writeLength(writer, 0); err != nil {
		return "", err
	}
	if err := writer.Flush(); err != nil {
		return "", err
	}
	reader := bufio.NewReader(io.LimitReader(conn, 4096))
	reply, err := reader.ReadString('\x00')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	reply = strings.TrimRight(reply, "\x00\r\n")
	if reply == "" {
		return "", fmt.Errorf("%w: an empty reply", errScanProtocol)
	}
	return reply, nil
}

// writeLength writes the four-byte big-endian chunk length.
func writeLength(writer io.Writer, length int) error {
	var size [4]byte
	size[0] = byte(length >> 24)
	size[1] = byte(length >> 16)
	size[2] = byte(length >> 8)
	size[3] = byte(length)
	_, err := writer.Write(size[:])
	return err
}

// detectionFromReply extracts the signature name from a `...: Name FOUND` reply.
func detectionFromReply(reply string) string {
	trimmed := strings.TrimSpace(reply)
	colon := strings.LastIndex(trimmed, ":")
	if colon < 0 || colon+1 >= len(trimmed) {
		return "unknown"
	}
	detection := strings.TrimSpace(trimmed[colon+1:])
	detection = strings.TrimSuffix(detection, "FOUND")
	detection = strings.TrimSpace(detection)
	if detection == "" {
		return "unknown"
	}
	if len(detection) > 256 {
		detection = detection[:256]
	}
	return detection
}

// cachedSignatureVersion returns the cached VERSION reply, querying clamd when it is missing.
//
// A successful reply is cached for the process lifetime. A failed query is not cached: the next
// scan tries again, so a scanner that came back is not stuck with an empty signature version.
func (s *ClamAVScanner) cachedSignatureVersion() string {
	s.versionMu.Lock()
	defer s.versionMu.Unlock()
	if s.version != nil && s.version.version != "" {
		return s.version.version
	}
	version := s.queryVersion()
	if version == "" {
		return ""
	}
	s.version = &engineVersion{version: version, at: time.Now().UTC()}
	return version
}

// queryVersion asks clamd for its version string.
func (s *ClamAVScanner) queryVersion() string {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	conn, err := s.dial(ctx)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return ""
		}
	}
	if _, err := conn.Write([]byte("zVERSION\x00")); err != nil {
		return ""
	}
	reader := bufio.NewReader(io.LimitReader(conn, 512))
	line, err := reader.ReadString('\x00')
	if err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	line = strings.TrimRight(line, "\x00\r\n")
	if !strings.HasPrefix(line, "ClamAV ") {
		return ""
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return ""
	}
	return truncateTo(fields[1], 128)
}

// truncateTo bounds a string.
func truncateTo(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// isTimeout reports whether the error is a network deadline.
func isTimeout(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return errors.Is(err, io.ErrUnexpectedEOF) && strings.Contains(err.Error(), "timeout")
}

// SignatureStale reports whether a signature date is older than the configured staleness bound.
func (s *ClamAVScanner) SignatureStale(_ context.Context, signatureDate domain.Timestamp,
	now domain.Timestamp) bool {
	if signatureDate.IsZero() || now.IsZero() {
		// An unknown signature date is not evidence of freshness; it is reported stale so an
		// operator looks, which is the safe side of the decision.
		return true
	}
	return now.Sub(signatureDate) > s.staleAfter
}
