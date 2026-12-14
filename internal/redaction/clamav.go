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
	// VersionCacheTTL bounds how long one VERSION reply is reused before clamd is asked again.
	//
	// A cached version is what an operator updates by reloading the signature database, so the
	// cache cannot last for the process lifetime: the false-positive release path requires a
	// rescan against a *new* database, and a permanently cached old version would make every
	// release look like a rescan with an unchanged database. Zero uses DefaultVersionCacheTTL.
	VersionCacheTTL time.Duration
	// Dial overrides the connection for tests. It receives the resolved address.
	Dial func(ctx context.Context) (net.Conn, error)
	// Now overrides the clock the version cache and staleness bound read. It is a test hook.
	Now func() time.Time
}

// DefaultClamAVTimeout bounds one inline scan.
const DefaultClamAVTimeout = 30 * time.Second

// DefaultSignatureStaleAfter is how old a signature database may be before it is reported stale.
const DefaultSignatureStaleAfter = 7 * 24 * time.Hour

// DefaultVersionCacheTTL is how long one clamd VERSION reply is reused.
//
// One minute is short enough that a database update is visible to the next scan after an operator
// reloads signatures, and long enough that a package of attachments does not query VERSION once per
// file. A release forces a refresh regardless of the TTL.
const DefaultVersionCacheTTL = time.Minute

// ClamAVScanner is the clamd-backed scanner.
type ClamAVScanner struct {
	network    string
	address    string
	timeout    time.Duration
	maxSize    int64
	staleAfter time.Duration
	dial       func(ctx context.Context) (net.Conn, error)
	// versionTTL bounds how long a VERSION reply is reused; see ClamAVConfig.VersionCacheTTL.
	versionTTL time.Duration
	// now is the clock the cache and the staleness bound read. It is a field so a test can advance
	// time without sleeping.
	now func() time.Time
	// versionMu guards the cached VERSION reply: one scanner instance is shared by every
	// preparation, so the cache must be safe under concurrent scans.
	versionMu sync.Mutex
	version   *engineVersion
}

// engineVersion is one parsed VERSION reply.
//
// clamd answers `ClamAV <engine>/<signature version>/<signature date>`, so one reply carries the
// engine version, the signature database version and that database's date. All three are recorded:
// the version is what a release compares, and the date is what the staleness bound reads.
type engineVersion struct {
	engineVersion    string
	signatureVersion string
	signatureDate    *time.Time
	// at is when this reply was read, so the cache can expire.
	at time.Time
}

// usable reports whether the reply names a signature database.
func (v engineVersion) usable() bool { return v.signatureVersion != "" }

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
	versionTTL := config.VersionCacheTTL
	if versionTTL < 0 {
		return nil, errors.New("ClamAV version cache TTL must not be negative")
	}
	if versionTTL == 0 {
		versionTTL = DefaultVersionCacheTTL
	}
	if versionTTL < time.Second || versionTTL > time.Hour {
		return nil, fmt.Errorf("ClamAV version cache TTL is outside [1s, 1h]: %s", versionTTL)
	}
	scanner := &ClamAVScanner{
		timeout:    timeout,
		maxSize:    maxSize,
		staleAfter: staleAfter,
		versionTTL: versionTTL,
		now:        time.Now,
	}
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
	if config.Now != nil {
		scanner.now = config.Now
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
	now := s.now().UTC()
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
			}, fmt.Errorf("%w: %w", ErrScanTimeout, err)
		case errors.Is(err, errScanProtocol):
			return domain.ScanOutcome{}, fmt.Errorf("%w: %w", ErrScanFailed, err)
		default:
			return domain.ScanOutcome{}, fmt.Errorf("%w: %w", domain.ErrScanUnavailable, err)
		}
	}
	outcome := s.outcome(ctx, now, false)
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
		// A hit is the one report whose database version is compared later, when a release asks for
		// a *different* one. It is therefore read fresh instead of from the cache: recording an
		// older cached version would let an unchanged database look updated.
		outcome = s.outcome(ctx, now, true)
		if outcome.SignatureVersion == "" {
			// A hit must name the database that flagged it: the quarantine record stores that version
			// so a release can require a *different*, updated one, and the model refuses a quarantine
			// entry without it. Reporting a hit with no version would make the finding unrecordable,
			// so it is refused here rather than written later as an invalid row.
			return domain.ScanOutcome{}, fmt.Errorf("%w: clamd did not report a signature version for a detection",
				ErrScanFailed)
		}
		outcome.Status = domain.ScanStatusInfected
		outcome.Detection = detectionFromReply(reply)
		outcome.Detail = "a malware signature matched"
		return outcome, nil
	case strings.HasPrefix(reply, "ERROR"):
		return domain.ScanOutcome{}, fmt.Errorf("%w: %s", ErrScanFailed, reply)
	default:
		return domain.ScanOutcome{}, fmt.Errorf("%w: %w: unexpected clamd reply %q",
			ErrScanFailed, errScanProtocol, reply)
	}
}

// outcome builds a scan report from the current signature database, without a verdict.
//
// The staleness bound is applied here rather than left to a caller: the record an operator reads is
// the one this function builds, so computing it anywhere else would leave the report claiming nothing
// about the database's age. An unknown date is reported stale, which is the safe side.
func (s *ClamAVScanner) outcome(ctx context.Context, now time.Time, force bool) domain.ScanOutcome {
	version := s.signatureVersion(ctx, force)
	return domain.ScanOutcome{
		Status:           domain.ScanStatusClean,
		Engine:           s.Name(),
		EngineVersion:    version.engineVersion,
		SignatureVersion: version.signatureVersion,
		SignatureDate:    version.datePointer(),
		SignatureStale:   s.SignatureStale(ctx, version.dateValue(), now),
		ScannedAt:        now,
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

// signatureVersion returns the clamd VERSION reply, from the cache when it is fresh.
//
// The cache is bounded by VersionCacheTTL rather than lasting for the process lifetime: an operator
// updates signatures by reloading clamd's database, and a permanently cached version would make that
// update invisible, so every false-positive release would look like a rescan against an unchanged
// database and be refused. A failed query is never cached, so a scanner that came back is not stuck
// with an empty version.
//
// A release passes force=true: the whole point of that rescan is to learn the *current* database, so
// waiting out the TTL there would refuse an update the operator has already made.
func (s *ClamAVScanner) signatureVersion(ctx context.Context, force bool) engineVersion {
	s.versionMu.Lock()
	defer s.versionMu.Unlock()
	now := s.now().UTC()
	if !force && s.version != nil && s.version.usable() && now.Sub(s.version.at) < s.versionTTL {
		return *s.version
	}
	version := s.queryVersion(ctx)
	if !version.usable() {
		return engineVersion{}
	}
	version.at = now
	s.version = &version
	return version
}

// RefreshVersion discards the cached VERSION reply so the next scan asks clamd again.
//
// It is the explicit entry point for an operator-driven reconciliation ("signatures were reloaded,
// reconcile now") and for a release, which must not compare against a stale cached version. It
// returns the version read afterwards, so a caller can log what it now believes.
func (s *ClamAVScanner) RefreshVersion(ctx context.Context) string {
	return s.signatureVersion(ctx, true).signatureVersion
}

// queryVersion asks clamd for its version string.
func (s *ClamAVScanner) queryVersion(ctx context.Context) engineVersion {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := s.dial(ctx)
	if err != nil {
		return engineVersion{}
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return engineVersion{}
		}
	}
	if _, err := conn.Write([]byte("zVERSION\x00")); err != nil {
		return engineVersion{}
	}
	reader := bufio.NewReader(io.LimitReader(conn, 512))
	line, err := reader.ReadString('\x00')
	if err != nil && !errors.Is(err, io.EOF) {
		return engineVersion{}
	}
	return parseVersionReply(strings.TrimRight(line, "\x00\r\n"))
}

// parseVersionReply parses `ClamAV <engine>/<signatures>/<date>`.
//
// The engine part is kept too: an operator reading the record wants to know which engine produced
// the verdict, not only which database. A reply missing the signature version is not usable — that
// is the field a release compares — but whatever was present is still returned.
func parseVersionReply(line string) engineVersion {
	const prefix = "ClamAV "
	if !strings.HasPrefix(line, prefix) {
		return engineVersion{}
	}
	remainder := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	if remainder == "" {
		return engineVersion{}
	}
	// The reply is `<engine>/<signatures>/<date>`, and the date itself contains spaces
	// (`14 Dec 2026`, or clamd's ctime form `Wed Dec 10 08:22:19 2026`). Splitting on the first two
	// slashes therefore keeps the date whole; splitting on whitespace first would cut it off.
	parts := strings.SplitN(remainder, "/", 3)
	version := engineVersion{
		engineVersion:    truncateTo(strings.TrimSpace(parts[0]), 128),
		signatureVersion: "",
	}
	if len(parts) >= 2 {
		version.signatureVersion = truncateTo(strings.TrimSpace(parts[1]), 128)
	}
	if len(parts) == 3 {
		if date, err := parseClamDate(parts[2]); err == nil {
			version.signatureDate = &date
		}
	}
	return version
}

// parseClamDate parses clamd's signature date, which is either `dd Mon yy` or `dd Mon yyyy`
// (for example `14 Dec 2026`). An unparsable date is not an error the scan can act on: it is
// reported as "unknown" and therefore stale.
func parseClamDate(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, errors.New("no signature date")
	}
	for _, layout := range []string{
		"02 Jan 2006", "02 Jan 06", "2006-01-02",
		// clamd's own form, which is a ctime-like stamp with two spaces before a single-digit day.
		"Mon Jan _2 15:04:05 2006", "Mon Jan 2 15:04:05 2006", "Jan _2 15:04:05 2006",
	} {
		if parsed, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized clamd signature date %q", value)
}

// datePointer renders the signature date for the report, or nil when it is unknown.
func (v engineVersion) datePointer() *domain.Timestamp {
	if v.signatureDate == nil {
		return nil
	}
	at := *v.signatureDate
	return &at
}

// dateValue renders the signature date, or the zero instant when it is unknown.
func (v engineVersion) dateValue() domain.Timestamp {
	if v.signatureDate == nil {
		return time.Time{}
	}
	return *v.signatureDate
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
