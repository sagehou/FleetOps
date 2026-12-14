package logs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
	"github.com/sagehou/FleetOps/internal/redactlog"
)

// Client is the signed Control Plane transport the poller needs.
//
// telemetry.HTTPClient satisfies it. The interface is declared here so the poller can be
// tested with a fake that never opens a socket and so this package does not depend on the
// delivery taxonomy of a different surface.
type Client interface {
	ClaimLogRequest(ctx context.Context) (*generated.AgentLogRequest, error)
	SubmitLogChunk(ctx context.Context, requestID string, chunk generated.AgentLogChunkRequest) (generated.AgentLogChunkAck, error)
}

// Defaults for the poller.
const (
	// DefaultPollInterval is how often an idle Agent asks for work.
	DefaultPollInterval = 2 * time.Second
	// DefaultConcurrency bounds requests one Agent reads at once.
	DefaultConcurrency = 4
	// chunkLines bounds one uploaded chunk.
	chunkLines = 64
	// chunkBytes bounds one uploaded chunk.
	chunkBytes = 16 << 10
	// heartbeatInterval renews the Control Plane lease for a quiet followed stream.
	heartbeatInterval = 10 * time.Second
)

// Errors used inside the poller.
var (
	errCanceled = errors.New("the control plane canceled the log request")
)

// PollerConfig configures a Poller.
type PollerConfig struct {
	// Client is required.
	Client Client
	// Source is required.
	Source adapters.LogSource
	// MaxLines returns the accepted Agent line limit. Nil uses the domain ceiling.
	MaxLines func() int
	// Enabled reports whether the accepted configuration grants a log capability. Nil
	// means enabled, which keeps the poller usable in an isolated test. A disabled poller
	// does not claim: an Agent with no log grant would otherwise get a 403 every poll and
	// fill the Control Plane audit chain with denial noise.
	Enabled func() bool
	// Logger receives operational lines without content.
	Logger *slog.Logger
	// Interval is the idle poll cadence. Zero uses DefaultPollInterval.
	Interval time.Duration
	// Concurrency bounds simultaneous reads. Zero uses DefaultConcurrency.
	Concurrency int
}

// Poller claims and executes on-demand log requests.
//
// It is started by the runtime with the process context and is stopped before the scheduler
// and the local database. A request is claimed once; a lost claim or a crash fails that
// request rather than replaying content.
type Poller struct {
	client   Client
	source   adapters.LogSource
	maxLines func() int
	enabled  func() bool
	logger   *slog.Logger
	interval time.Duration
	sem      chan struct{}
	scrubber *redactlog.Scrubber
	// collector runs the collection-stage redaction catalogue (#45) before upload. It applies the
	// same versioned rule set the Control Plane's export pass applies, so stage one and stage two
	// cannot drift into two different policies.
	collector *redaction.Collector

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewPoller validates the configuration.
func NewPoller(config PollerConfig) (*Poller, error) {
	if config.Client == nil {
		return nil, errors.New("logs: a Control Plane client is required")
	}
	if config.Source == nil {
		return nil, errors.New("logs: a log source is required")
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.Interval <= 0 {
		config.Interval = DefaultPollInterval
	}
	concurrency := config.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if config.MaxLines == nil {
		config.MaxLines = func() int { return domain.MaxLogLines }
	}
	return &Poller{
		client:    config.Client,
		source:    config.Source,
		maxLines:  config.MaxLines,
		enabled:   config.Enabled,
		logger:    config.Logger,
		interval:  config.Interval,
		sem:       make(chan struct{}, concurrency),
		scrubber:  redactlog.New(),
		collector: redaction.NewCollector(contract.RedactionProfileStandard, nil),
	}, nil
}

// Start launches the claim loop. It is safe to call once.
func (p *Poller) Start(parent context.Context) {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	p.started = true
	p.cancel = cancel
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.loop(ctx)
	}()
}

// Stop cancels every in-flight read and waits for the loop and its requests.
func (p *Poller) Stop() {
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

// loop claims work until the context ends.
func (p *Poller) loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if p.enabled != nil && !p.enabled() {
			p.sleep(ctx)
			continue
		}
		select {
		case p.sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		request, err := p.client.ClaimLogRequest(ctx)
		if err != nil {
			<-p.sem
			if ctx.Err() != nil {
				return
			}
			p.logger.Warn("claim log request failed", slog.String("error", err.Error()))
			p.sleep(ctx)
			continue
		}
		if request == nil {
			<-p.sem
			p.sleep(ctx)
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer func() { <-p.sem }()
			p.execute(ctx, request)
		}()
	}
}

// sleep waits one idle interval or until the context ends.
func (p *Poller) sleep(ctx context.Context) {
	timer := time.NewTimer(p.interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// execute reads one request and delivers its chunks.
func (p *Poller) execute(parent context.Context, request *generated.AgentLogRequest) {
	timeout := time.Until(request.Deadline)
	if timeout <= 0 {
		p.logger.Warn("log request is already past its deadline", slog.String("request_id", request.RequestID))
		return
	}
	// A server clock ahead of the Agent could otherwise produce an unbounded read. The
	// server's stream lifetime is the upper bound; this is a second, local cap.
	if timeout > domain.MaxLogStreamDuration+15*time.Second {
		timeout = domain.MaxLogStreamDuration + 15*time.Second
	}
	readCtx, cancelRead := context.WithTimeout(parent, timeout)
	defer cancelRead()

	maxLines := p.maxLines()
	if maxLines <= 0 || maxLines > domain.MaxLogLines {
		maxLines = domain.MaxLogLines
	}
	lines := int(request.Lines)
	truncated := false
	if lines > maxLines {
		lines = maxLines
		truncated = true
	}
	maxBytes := int(request.MaxBytes)
	if maxBytes <= 0 || maxBytes > domain.MaxLogBytes {
		maxBytes = domain.MaxLogBytes
	}

	sender := &chunkSender{
		client:    p.client,
		requestID: request.RequestID,
	}
	heartbeatCtx, cancelHeartbeat := context.WithCancel(readCtx)
	defer cancelHeartbeat()
	go func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				if err := sender.send(heartbeatCtx, nil, false, false, ""); err != nil {
					if errors.Is(err, errCanceled) {
						cancelRead()
					}
					return
				}
			}
		}
	}()

	readRequest := adapters.LogReadRequest{
		Source:   string(request.Source),
		Target:   request.Target,
		Lines:    lines,
		Since:    request.Since.UTC(),
		Until:    request.Until.UTC(),
		Follow:   request.Follow,
		MaxBytes: maxBytes,
	}
	emittedLines := 0
	emittedBytes := 0
	batch := make([]generated.LogLine, 0, chunkLines)
	batchBytes := 0

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		lines := batch
		batch = make([]generated.LogLine, 0, chunkLines)
		batchBytes = 0
		if err := sender.send(readCtx, lines, false, false, ""); err != nil {
			if errors.Is(err, errCanceled) {
				cancelRead()
			}
			return err
		}
		return nil
	}

	readErr := p.source.Read(readCtx, readRequest, func(line adapters.LogReadLine) error {
		message, lineTruncated := redactlog.Truncate(line.Message, domain.MaxLogLineBytes)
		cleaned, redacted := p.scrubber.Scrub(message)
		// Stage one of the two-stage redaction (#45): the same versioned catalogue the Control
		// Plane runs again before packaging. A line the shared log scrubber missed on one pass can
		// still be caught here, and the export pass always runs regardless of what this reports.
		cleaned, collectorRedacted := p.collector.Scrub(cleaned)
		redacted = redacted || collectorRedacted
		if len(cleaned) > domain.MaxLogLineBytes {
			cleaned, _ = redactlog.Truncate(cleaned, domain.MaxLogLineBytes)
			lineTruncated = true
		}
		if emittedLines >= lines || emittedBytes+len(cleaned) > maxBytes {
			truncated = true
			return errLogBound
		}
		emittedLines++
		emittedBytes += len(cleaned)
		if lineTruncated || redacted {
			truncated = true
		}
		streamName := contract.LogStreamName(line.Stream)
		if !knownStream(streamName) {
			streamName = defaultStream(request.Source)
		}
		mapped := generated.LogLine{
			Stream:  generated.LogStreamName(streamName),
			Message: cleaned,
		}
		if !line.Timestamp.IsZero() {
			observed := line.Timestamp.UTC()
			mapped.Timestamp = &observed
		}
		if lineTruncated || redacted {
			value := true
			mapped.Truncated = &value
		}
		batch = append(batch, mapped)
		batchBytes += len(cleaned)
		if len(batch) >= chunkLines || batchBytes >= chunkBytes {
			return flush()
		}
		return nil
	})

	if err := flush(); err != nil {
		return
	}
	switch {
	case readErr == nil || errors.Is(readErr, errLogBound):
		finalCtx, cancelFinal := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelFinal()
		_ = sender.send(finalCtx, nil, true, truncated, "")
	case readCtx.Err() != nil:
		// The Control Plane canceled the request or the deadline passed; there is no one
		// left to receive a final chunk.
		return
	default:
		p.logger.Warn("read log source failed",
			slog.String("request_id", request.RequestID),
			slog.String("error", readErr.Error()))
		finalCtx, cancelFinal := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelFinal()
		_ = sender.send(finalCtx, nil, true, true, "source_failed")
	}
}

// chunkSender serializes sequence numbers and retries a delivery without changing its
// sequence, so a lost response cannot duplicate lines.
type chunkSender struct {
	client    Client
	requestID string

	mu       sync.Mutex
	sequence int64
}

// send uploads one chunk. It returns errCanceled when the server says to stop.
func (s *chunkSender) send(ctx context.Context, lines []generated.LogLine, done, truncated bool, failure string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	chunk := generated.AgentLogChunkRequest{
		Sequence: s.sequence,
		Lines:    lines,
		Done:     done,
	}
	if truncated {
		value := true
		chunk.Truncated = &value
	}
	if failure != "" {
		value := failure
		chunk.Failure = &value
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		ack, err := s.client.SubmitLogChunk(ctx, s.requestID, chunk)
		if err == nil {
			if ack.Canceled {
				return errCanceled
			}
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("deliver log chunk: %w", lastErr)
}

// knownStream reports whether a line's stream name is declared.
func knownStream(name contract.LogStreamName) bool {
	switch name {
	case contract.LogStreamNameStdout, contract.LogStreamNameStderr,
		contract.LogStreamNameJournal, contract.LogStreamNameFile:
		return true
	default:
		return false
	}
}

// defaultStream maps a source to the stream name used when a source omits one.
func defaultStream(source generated.LogSourceKind) contract.LogStreamName {
	switch source {
	case generated.LogSourceKindDocker:
		return contract.LogStreamNameStdout
	case generated.LogSourceKindJournal:
		return contract.LogStreamNameJournal
	default:
		return contract.LogStreamNameFile
	}
}
