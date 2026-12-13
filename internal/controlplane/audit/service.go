// Package audit implements the Control Plane audit application service.
//
// It owns the decisions around the hash chain: redaction before persistence, signed
// checkpoints, read-only verification and explainable retention. REST, CLI and MCP adapters
// call the same methods; no adapter recomputes a chain hash or decides whether a checkpoint
// signature is acceptable.
package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	auditcore "github.com/sagehou/FleetOps/internal/audit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Errors an adapter maps to a stable response.
var (
	// ErrForbidden reports a caller without instance-wide audit administration.
	ErrForbidden = errors.New("audit access forbidden")
	// ErrCheckpointsUnavailable reports a service built without a signing key and verifier.
	ErrCheckpointsUnavailable = errors.New("audit checkpoints are not configured")
	// ErrNoAuditEvents reports a checkpoint request before the first event exists.
	ErrNoAuditEvents = errors.New("audit chain has no events to checkpoint")
	// ErrInvalidRequest reports an invalid filter, order or limit.
	ErrInvalidRequest = errors.New("invalid audit request")
)

const (
	timestampLayout     = "2006-01-02T15:04:05.000000000Z07:00"
	defaultMaxEvents    = 1000
	defaultMaxInterval  = 24 * time.Hour
	defaultVerifyEvents = 50000
	hardVerifyEvents    = 1_000_000
	verifyBatchSize     = 500
)

var actionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

// CheckpointPolicy decides when a new signed checkpoint is due.
//
// MaxEvents and MaxInterval are independent: either one reaching its threshold creates a
// checkpoint. Zero disables that trigger. A zero policy is replaced by the documented
// defaults in New.
type CheckpointPolicy struct {
	MaxEvents   int64
	MaxInterval time.Duration
}

// Config configures the audit service.
type Config struct {
	Store    persistence.Store
	Signer   auditcore.Signer
	Verifier auditcore.Verifier
	Clock    domain.Clock
	// NewID generates checkpoint identifiers. It is injectable for deterministic tests.
	NewID func() (string, error)
	// Checkpoint controls automatic checkpoint creation.
	Checkpoint CheckpointPolicy
	// Retention is the category-specific retention policy. An empty policy keeps data.
	Retention domain.AuditRetentionPolicy
	// Anchor publishes checkpoints outside the database. The zero value is a disabled
	// anchor, which is honest and never fails a local commit.
	Anchor auditcore.Anchor
	Logger *slog.Logger
}

// Service implements app.AuditService and app.AuditIntegrityService.
type Service struct {
	store      persistence.Store
	signer     auditcore.Signer
	verifier   auditcore.Verifier
	clock      domain.Clock
	newID      func() (string, error)
	checkpoint CheckpointPolicy
	retention  domain.AuditRetentionPolicy
	anchor     auditcore.Anchor
	logger     *slog.Logger
}

var (
	_ app.AuditService          = (*Service)(nil)
	_ app.AuditIntegrityService = (*Service)(nil)
)

// New validates the configuration and returns the service.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("audit: store is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.Signer != nil && config.Verifier == nil {
		return nil, errors.New("audit: a checkpoint signer requires a verifier")
	}
	if config.Signer != nil && config.Signer.KeyID() == "" {
		return nil, errors.New("audit: checkpoint signer must expose a key id")
	}
	if config.Signer != nil {
		// A serving instance pins verification to the key it signs with. A self-consistent
		// checkpoint signed by any other key must not pass as trusted evidence.
		config.Verifier = auditcore.PinnedVerifier{Verifier: config.Verifier, KeyID: config.Signer.KeyID()}
	}
	if config.Checkpoint.MaxEvents < 0 || config.Checkpoint.MaxInterval < 0 {
		return nil, errors.New("audit: checkpoint thresholds must not be negative")
	}
	if config.Checkpoint.MaxEvents == 0 && config.Checkpoint.MaxInterval == 0 {
		config.Checkpoint = CheckpointPolicy{
			MaxEvents:   defaultMaxEvents,
			MaxInterval: defaultMaxInterval,
		}
	}
	if config.Anchor == nil {
		config.Anchor = auditcore.NoopAnchor{}
	}
	if err := validateRetention(config.Retention); err != nil {
		return nil, err
	}
	return &Service{
		store:      config.Store,
		signer:     config.Signer,
		verifier:   config.Verifier,
		clock:      config.Clock,
		newID:      config.NewID,
		checkpoint: config.Checkpoint,
		retention:  config.Retention,
		anchor:     config.Anchor,
		logger:     config.Logger,
	}, nil
}

// Record appends one standalone audit event. A checkpoint failure never rolls back the event:
// the local audit record is the security-critical write, and the external copy is retryable.
func (s *Service) Record(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error) {
	prepared, err := s.prepareEvent(event)
	if err != nil {
		return domain.AuditEvent{}, err
	}
	var stored domain.AuditEvent
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var appendErr error
		stored, appendErr = repos.Audit().AppendAuditEvent(ctx, prepared)
		return appendErr
	})
	if err != nil {
		return domain.AuditEvent{}, err
	}
	if _, _, checkpointErr := s.MaybeCheckpoint(ctx); checkpointErr != nil {
		s.logger.Warn("audit checkpoint after event failed", "error", checkpointErr)
	}
	return stored, nil
}

// RecordTx appends an event inside a caller-owned transaction. It exists so authentication can
// persist its state change and audit record atomically without this package opening a nested
// transaction that SQLite does not support.
func (s *Service) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	if repos == nil || repos.Audit() == nil {
		return domain.AuditEvent{}, errors.New("audit: repositories are required")
	}
	prepared, err := s.prepareEvent(event)
	if err != nil {
		return domain.AuditEvent{}, err
	}
	return repos.Audit().AppendAuditEvent(ctx, prepared)
}

// ListAuditEvents returns a read-only page. Audit access is instance-wide and human-only until
// Issue #31 provides resource-scoped audit grants; a partial filter would leak the existence
// and ordering of events outside the caller's scope.
func (s *Service) ListAuditEvents(ctx context.Context, actor app.Actor, filter app.AuditFilter, page app.PageRequest) (app.ListResult[domain.AuditEvent], error) {
	if err := authorizeAuditRead(actor); err != nil {
		return app.ListResult[domain.AuditEvent]{}, err
	}
	descending, err := sortDescending(page.Order)
	if err != nil {
		return app.ListResult[domain.AuditEvent]{}, err
	}
	limit := page.Limit
	if limit <= 0 || limit > persistence.MaxPageLimit {
		limit = persistence.DefaultPageLimit
	}
	filterValue := persistence.AuditEventFilter{}
	if filter.Action != nil {
		action := strings.TrimSpace(*filter.Action)
		if action != "" {
			filterValue.Action = &action
		}
	}
	filterValue.Outcome = filter.Outcome
	filterValue.TaskID = filter.TaskID
	filterValue.From = filter.From
	filterValue.To = filter.To
	result, err := s.store.Audit().ListAuditEvents(ctx, filterValue, persistence.Page{
		Cursor:     page.Cursor,
		Limit:      limit,
		Descending: descending,
	})
	if err != nil {
		return app.ListResult[domain.AuditEvent]{}, err
	}
	return app.ListResult[domain.AuditEvent]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      limit,
		},
	}, nil
}

// CreateCheckpoint signs the current chain head. An unchanged head returns the existing
// checkpoint, so a retry cannot create a second statement about the same sequence.
func (s *Service) CreateCheckpoint(ctx context.Context, actor app.Actor) (domain.AuditCheckpoint, error) {
	if err := authorizeAuditAdmin(actor); err != nil {
		return domain.AuditCheckpoint{}, err
	}
	checkpoint, _, err := s.createCheckpoint(ctx)
	return checkpoint, err
}

// MaybeCheckpoint creates a checkpoint when the configured count or interval is due.
func (s *Service) MaybeCheckpoint(ctx context.Context) (domain.AuditCheckpoint, bool, error) {
	if s.signer == nil {
		return domain.AuditCheckpoint{}, false, nil
	}
	var head persistence.AuditHead
	var latest domain.AuditCheckpoint
	var hasCheckpoint bool
	err := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var readErr error
		head, readErr = repos.Audit().AuditHead(ctx)
		if readErr != nil {
			return readErr
		}
		latest, readErr = repos.Audit().LatestCheckpoint(ctx)
		if readErr == nil {
			hasCheckpoint = true
			return nil
		}
		if errors.Is(readErr, persistence.ErrNotFound) {
			return nil
		}
		return readErr
	})
	if err != nil {
		return domain.AuditCheckpoint{}, false, err
	}
	if head.HeadSequence == 0 {
		return domain.AuditCheckpoint{}, false, nil
	}
	if hasCheckpoint && latest.Sequence > head.HeadSequence {
		return domain.AuditCheckpoint{}, false, errors.New("audit: latest checkpoint is ahead of the committed chain head")
	}
	if hasCheckpoint && latest.Sequence == head.HeadSequence {
		return latest, false, nil
	}
	due := false
	eventsSince := head.HeadSequence
	if hasCheckpoint {
		eventsSince = head.HeadSequence - latest.Sequence
		if s.checkpoint.MaxInterval > 0 && s.now().Sub(latest.CreatedAt) >= s.checkpoint.MaxInterval {
			due = true
		}
	} else if s.checkpoint.MaxInterval > 0 && !head.FirstRecordedAt.IsZero() &&
		s.now().Sub(head.FirstRecordedAt) >= s.checkpoint.MaxInterval {
		// Before the first checkpoint the interval is measured from the oldest retained
		// event. Without this branch an interval-only policy would never produce one.
		due = true
	}
	if s.checkpoint.MaxEvents > 0 && eventsSince >= s.checkpoint.MaxEvents {
		due = true
	}
	if !due {
		return domain.AuditCheckpoint{}, false, nil
	}
	return s.createCheckpoint(ctx)
}

// createCheckpoint performs the atomic head read, signature and insert. Anchoring happens
// after the local commit and is deliberately best effort.
func (s *Service) createCheckpoint(ctx context.Context) (domain.AuditCheckpoint, bool, error) {
	if s.signer == nil || s.verifier == nil {
		return domain.AuditCheckpoint{}, false, ErrCheckpointsUnavailable
	}
	var (
		checkpoint domain.AuditCheckpoint
		created    bool
	)
	now := s.now()
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		head, err := repos.Audit().AuditHead(ctx)
		if err != nil {
			return err
		}
		if head.HeadSequence == 0 {
			return ErrNoAuditEvents
		}
		latest, err := repos.Audit().LatestCheckpoint(ctx)
		if err == nil {
			if latest.Sequence > head.HeadSequence {
				return fmt.Errorf("audit: latest checkpoint is ahead of the committed chain head")
			}
			if latest.Sequence == head.HeadSequence {
				checkpoint = latest
				return nil
			}
		}
		if err != nil && !errors.Is(err, persistence.ErrNotFound) {
			return err
		}
		id, idErr := s.newID()
		if idErr != nil {
			return idErr
		}
		previousHash := auditcore.GenesisHash
		previousID := ""
		if err == nil {
			previousHash = latest.PayloadHash
			previousID = latest.ID
		}
		payload := auditcore.CheckpointPayload{
			SchemaVersion:          auditcore.SchemaVersion,
			CheckpointID:           id,
			Sequence:               head.HeadSequence,
			EventHash:              head.HeadHash,
			PreviousCheckpointID:   previousID,
			PreviousCheckpointHash: previousHash,
			LegacyThroughSequence:  head.LegacyThroughSequence,
			CreatedAt:              formatTimestamp(now),
		}
		signed, signErr := auditcore.BuildCheckpoint(payload, s.signer)
		if signErr != nil {
			return signErr
		}
		checkpoint = domainCheckpoint(signed, now)
		if insertErr := repos.Audit().InsertCheckpoint(ctx, checkpoint); insertErr != nil {
			return insertErr
		}
		created = true
		return nil
	})
	if err != nil {
		return domain.AuditCheckpoint{}, false, err
	}
	if !created {
		return checkpoint, false, nil
	}
	checkpoint.Anchors = s.publishAnchor(ctx, checkpoint)
	return checkpoint, true, nil
}

// publishAnchor records the external attempt. A failure returns a failed receipt and never an
// error: the checkpoint is already durable and an unavailable anchor is an operational signal,
// not a reason to discard local audit.
func (s *Service) publishAnchor(ctx context.Context, checkpoint domain.AuditCheckpoint) []domain.AuditAnchorReceipt {
	if s.anchor == nil {
		return nil
	}
	now := s.now()
	anchorName := s.anchor.Name()
	if anchorName == "" {
		anchorName = "unnamed"
	}
	receipt := domain.AuditAnchorReceipt{
		CheckpointID: checkpoint.ID,
		AnchorName:   anchorName,
		Attempts:     1,
		UpdatedAt:    now,
	}
	external, err := s.anchor.Anchor(ctx, coreCheckpoint(checkpoint))
	if err != nil {
		receipt.Status = domain.AuditAnchorStatusFailed
		// The error text is deliberately not persisted: an anchor endpoint can carry a
		// credential in its URL, and the audit receipt must not become the leak.
		receipt.Detail = "external anchor unavailable"
		s.logger.Warn("audit checkpoint anchor failed; local checkpoint retained",
			"checkpoint_id", checkpoint.ID, "anchor", anchorName, "error_code", "anchor_failed")
	} else {
		switch external.Status {
		case domain.AuditAnchorStatusAnchored, domain.AuditAnchorStatusPending,
			domain.AuditAnchorStatusFailed, domain.AuditAnchorStatusDisabled:
			receipt.Status = external.Status
		default:
			receipt.Status = domain.AuditAnchorStatusFailed
			receipt.Detail = "external anchor returned an unknown status"
		}
		receipt.Reference = auditcore.TrimForDetail(external.Reference, 1024)
		if receipt.Detail == "" {
			receipt.Detail = auditcore.TrimForDetail(external.Detail, 512)
		}
		if external.AnchoredAt != "" {
			if parsed, parseErr := time.Parse(time.RFC3339Nano, external.AnchoredAt); parseErr == nil {
				receipt.AnchoredAt = &parsed
			}
		}
	}
	if saveErr := s.store.Audit().SaveAnchor(ctx, receipt); saveErr != nil {
		s.logger.Warn("audit anchor receipt could not be saved", "checkpoint_id", checkpoint.ID, "error", saveErr)
	}
	return []domain.AuditAnchorReceipt{receipt}
}

// Verify is the unauthenticated read-only verifier used by a local operator command. Adapters
// must call VerifyChain, which performs the authorization check first.
func (s *Service) Verify(ctx context.Context, options app.AuditVerificationOptions) (domain.AuditVerificationReport, error) {
	return s.verify(ctx, options)
}

// VerifyChain verifies the retained chain and checkpoint signatures for an authorized caller.
func (s *Service) VerifyChain(ctx context.Context, actor app.Actor, options app.AuditVerificationOptions) (domain.AuditVerificationReport, error) {
	if err := authorizeAuditRead(actor); err != nil {
		return domain.AuditVerificationReport{}, err
	}
	return s.verify(ctx, options)
}

func (s *Service) verify(ctx context.Context, options app.AuditVerificationOptions) (domain.AuditVerificationReport, error) {
	maxEvents := options.MaxEvents
	if maxEvents <= 0 {
		maxEvents = defaultVerifyEvents
	}
	if maxEvents > hardVerifyEvents {
		maxEvents = hardVerifyEvents
	}
	report := domain.AuditVerificationReport{
		VerifiedAt: s.now(),
		Status:     domain.AuditVerificationVerified,
	}
	err := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		head, err := repos.Audit().AuditHead(ctx)
		if err != nil {
			return err
		}
		segments, err := repos.Audit().ListRetentionSegments(ctx)
		if err != nil {
			return err
		}
		checkpoints, err := loadCheckpoints(ctx, repos.Audit())
		if err != nil {
			return err
		}
		records, truncated, err := loadRecords(ctx, repos.Audit(), head.LegacyThroughSequence+1, maxEvents)
		if err != nil {
			return err
		}
		expectedPrefix, truncatedPrefix := prefixBoundary(records, segments, head)
		chainReport := auditcore.VerifyChain(records, auditcore.VerifyOptions{
			ExpectedPrefixHash:    expectedPrefix,
			LegacyThroughSequence: head.LegacyThroughSequence,
			LegacyHeadHash:        head.LegacyHeadHash,
			TruncatedPrefix:       truncatedPrefix,
		})
		report.CheckedEvents = chainReport.CheckedEvents
		report.FirstSequence = chainReport.FirstSequence
		report.LastSequence = chainReport.LastSequence
		report.HeadHash = chainReport.HeadHash
		if len(records) == 0 {
			report.HeadHash = head.HeadHash
		}
		report.LegacyPrefixEvents = head.LegacyThroughSequence
		report.TruncatedPrefix = truncatedPrefix
		report.Truncated = truncated
		report.CheckpointsChecked = len(checkpoints)
		if issue := verifyRetentionSegments(segments, checkpoints); issue != nil {
			setBreak(&report, issue)
		}
		if issue := verifyRetentionAgainstRecords(segments, records); issue != nil {
			setBreak(&report, issue)
		}
		if len(checkpoints) > 0 {
			report.LastCheckpointID = checkpoints[len(checkpoints)-1].ID
			report.LastCheckpointSequence = checkpoints[len(checkpoints)-1].Sequence
		}
		if chainReport.Status == "broken" {
			report.Status = domain.AuditVerificationBroken
			if chainReport.FirstBroken != nil {
				report.FirstBroken = &domain.AuditChainBreak{
					Sequence: chainReport.FirstBroken.Sequence,
					EventID:  chainReport.FirstBroken.EventID,
					Reason:   chainReport.FirstBroken.Reason,
					Expected: chainReport.FirstBroken.Expected,
					Actual:   chainReport.FirstBroken.Actual,
				}
			}
		} else {
			switch {
			case truncated:
				report.Status = domain.AuditVerificationTruncated
			case truncatedPrefix:
				report.Status = domain.AuditVerificationVerifiedAfterRetention
			case head.LegacyThroughSequence > 0:
				report.Status = domain.AuditVerificationVerifiedLegacy
			default:
				report.Status = domain.AuditVerificationVerified
			}
		}

		// The chain state must describe the same retained head. A mismatch means a row or
		// the state table changed outside the append path.
		retainedHead := ""
		if len(records) > 0 {
			retainedHead = records[len(records)-1].Hash
			if !truncated && records[len(records)-1].Sequence != head.HeadSequence {
				setBreak(&report, &domain.AuditChainBreak{
					Sequence: head.HeadSequence,
					Reason:   "head_mismatch",
					Expected: "last retained sequence",
					Actual:   fmt.Sprintf("%d", records[len(records)-1].Sequence),
				})
			}
		} else if len(checkpoints) > 0 && checkpoints[len(checkpoints)-1].Sequence == head.HeadSequence {
			retainedHead = checkpoints[len(checkpoints)-1].EventHash
		}
		if !truncated && head.HeadSequence > 0 && retainedHead != "" && retainedHead != head.HeadHash {
			setBreak(&report, &domain.AuditChainBreak{
				Sequence: head.HeadSequence,
				Reason:   "head_mismatch",
				Expected: head.HeadHash,
				Actual:   retainedHead,
			})
		}
		if !truncated && head.HeadSequence > head.LegacyThroughSequence && len(records) == 0 {
			explained := false
			for _, segment := range segments {
				if segment.LastDeletedSequence == head.HeadSequence {
					explained = true
					break
				}
			}
			if !explained {
				setBreak(&report, &domain.AuditChainBreak{
					Sequence: head.HeadSequence,
					Reason:   "missing_retained_chain",
				})
			}
		}

		if len(checkpoints) > 0 {
			coreCheckpoints := make([]auditcore.Checkpoint, 0, len(checkpoints))
			for _, checkpoint := range checkpoints {
				coreCheckpoints = append(coreCheckpoints, coreCheckpoint(checkpoint))
			}
			if issue := auditcore.VerifyCheckpointChain(coreCheckpoints, s.verifier); issue != nil {
				setBreak(&report, &domain.AuditChainBreak{
					Sequence: issue.Sequence,
					EventID:  issue.CheckpointID,
					Reason:   issue.Reason,
					Actual:   issue.Detail,
				})
			}
			hashes := make(map[int64]string, len(records))
			for _, record := range records {
				hashes[record.Sequence] = record.Hash
			}
			lastRetained := int64(0)
			if len(records) > 0 {
				lastRetained = records[len(records)-1].Sequence
			}
			deletedHashes := make(map[int64]string, len(segments))
			for _, segment := range segments {
				deletedHashes[segment.LastDeletedSequence] = segment.LastDeletedHash
			}
			for _, checkpoint := range checkpoints {
				if truncated && checkpoint.Sequence > lastRetained {
					continue
				}
				if checkpoint.Sequence > head.HeadSequence {
					setBreak(&report, &domain.AuditChainBreak{
						Sequence: checkpoint.Sequence,
						EventID:  checkpoint.ID,
						Reason:   auditcore.ReasonCheckpoint,
						Actual:   "checkpoint is ahead of the committed chain head",
					})
					continue
				}
				expected, ok := hashes[checkpoint.Sequence]
				if !ok {
					expected, ok = deletedHashes[checkpoint.Sequence]
				}
				if !ok {
					if checkpoint.Sequence > head.LegacyThroughSequence {
						setBreak(&report, &domain.AuditChainBreak{
							Sequence: checkpoint.Sequence,
							EventID:  checkpoint.ID,
							Reason:   auditcore.ReasonCheckpoint,
							Actual:   "checkpoint covers no retained or explained sequence",
						})
					}
					continue
				}
				if checkpoint.EventHash != expected {
					setBreak(&report, &domain.AuditChainBreak{
						Sequence: checkpoint.Sequence,
						EventID:  checkpoint.ID,
						Reason:   auditcore.ReasonCheckpoint,
						Expected: expected,
						Actual:   checkpoint.EventHash,
					})
				}
			}
			if options.VerifyAnchors {
				report.AnchorsChecked, report.AnchorsVerified, report.AnchorIssues = s.verifyAnchors(ctx, checkpoints)
			}
		}
		return nil
	})
	if err != nil {
		return domain.AuditVerificationReport{}, err
	}
	return report, nil
}

// verifyRetentionSegments enforces the explainable-boundary rule: segments must cover a
// contiguous prefix and each segment must end exactly at its signed checkpoint, with the hash
// that checkpoint committed to. A segment inserted for the middle of the chain is therefore
// rejected even if the remaining rows happen to link up locally.
func verifyRetentionSegments(segments []domain.AuditRetentionSegment, checkpoints []domain.AuditCheckpoint) *domain.AuditChainBreak {
	byID := make(map[string]domain.AuditCheckpoint, len(checkpoints))
	for _, checkpoint := range checkpoints {
		byID[checkpoint.ID] = checkpoint
	}
	expectedStart := int64(1)
	for _, segment := range segments {
		if segment.FirstDeletedSequence != expectedStart {
			return &domain.AuditChainBreak{
				Sequence: segment.FirstDeletedSequence,
				Reason:   auditcore.ReasonCheckpoint,
				Expected: fmt.Sprintf("%d", expectedStart),
				Actual:   fmt.Sprintf("%d", segment.FirstDeletedSequence),
			}
		}
		checkpoint, ok := byID[segment.CheckpointID]
		if !ok || checkpoint.Sequence != segment.LastDeletedSequence || checkpoint.EventHash != segment.LastDeletedHash {
			return &domain.AuditChainBreak{
				Sequence: segment.LastDeletedSequence,
				EventID:  segment.ID,
				Reason:   auditcore.ReasonCheckpoint,
				Actual:   "retention segment does not match its checkpoint boundary",
			}
		}
		expectedStart = segment.LastDeletedSequence + 1
	}
	return nil
}

// verifyRetentionAgainstRecords rejects a segment that claims a range still present in the
// retained table. A partial delete would otherwise leave both a tombstone and live rows.
func verifyRetentionAgainstRecords(segments []domain.AuditRetentionSegment, records []auditcore.Record) *domain.AuditChainBreak {
	for _, segment := range segments {
		for _, record := range records {
			if record.Sequence >= segment.FirstDeletedSequence && record.Sequence <= segment.LastDeletedSequence {
				return &domain.AuditChainBreak{
					Sequence: record.Sequence,
					EventID:  record.ID,
					Reason:   auditcore.ReasonCheckpoint,
					Actual:   "retention segment overlaps a retained record",
				}
			}
		}
	}
	return nil
}

func (s *Service) verifyAnchors(ctx context.Context, checkpoints []domain.AuditCheckpoint) (int, int, []string) {
	checked, verified := 0, 0
	issues := []string{}
	for _, checkpoint := range checkpoints {
		for _, receipt := range checkpoint.Anchors {
			checked++
			switch receipt.Status {
			case domain.AuditAnchorStatusAnchored:
				if s.anchor == nil || receipt.AnchorName != s.anchor.Name() {
					issues = append(issues, fmt.Sprintf("checkpoint %s: anchor %s is not configured",
						checkpoint.ID, receipt.AnchorName))
					continue
				}
				if err := s.anchor.Verify(ctx, coreCheckpoint(checkpoint), coreAnchorReceipt(receipt)); err != nil {
					issues = append(issues, fmt.Sprintf("checkpoint %s: external anchor verification failed", checkpoint.ID))
					continue
				}
				verified++
			case domain.AuditAnchorStatusDisabled:
				// Explicitly disabled is not an anchor failure.
			default:
				issues = append(issues, fmt.Sprintf("checkpoint %s: anchor %s is %s",
					checkpoint.ID, receipt.AnchorName, receipt.Status))
			}
		}
	}
	sort.Strings(issues)
	return checked, verified, issues
}

// SweepRetention removes only complete checkpointed prefixes. A segment is eligible when every
// record in it has expired under its own category; one unexpired record keeps the whole segment
// and every later segment, which is what keeps the retained chain contiguous.
func (s *Service) SweepRetention(ctx context.Context, actor app.Actor, now domain.Timestamp) (domain.AuditRetentionResult, error) {
	if err := authorizeAuditAdmin(actor); err != nil {
		return domain.AuditRetentionResult{}, err
	}
	return s.sweepRetentionBounded(ctx, now, 0)
}

// SweepRetentionBackground applies the configured retention policy without an actor. It exists
// for the Issue #28 maintenance scheduler, which runs inside the Control Plane and has already
// been authorized by process ownership.
//
// maxEvents bounds the number of deleted audit rows. A complete checkpointed segment is the
// smallest removable unit, so the bound is applied at segment boundaries: a segment larger than
// the bound is still removed whole, and a second call continues with the next segment. Zero means
// unbounded and is used only by explicit operator paths.
func (s *Service) SweepRetentionBackground(ctx context.Context, now domain.Timestamp, maxEvents int64) (domain.AuditRetentionResult, error) {
	if maxEvents < 0 {
		return domain.AuditRetentionResult{}, errors.New("audit: retention event bound must not be negative")
	}
	return s.sweepRetentionBounded(ctx, now, maxEvents)
}

// sweepRetention is the trusted background form. It performs the same complete-prefix rule
// without an actor because the control plane scheduler already runs inside the service.
func (s *Service) sweepRetention(ctx context.Context, now domain.Timestamp) (domain.AuditRetentionResult, error) {
	return s.sweepRetentionBounded(ctx, now, 0)
}

// sweepRetentionBounded is the shared implementation. maxEvents is a soft bound applied after
// each complete checkpointed segment; see SweepRetentionBackground.
func (s *Service) sweepRetentionBounded(ctx context.Context, now domain.Timestamp, maxEvents int64) (domain.AuditRetentionResult, error) {
	if len(s.retention.Categories) == 0 && s.retention.Default <= 0 {
		return domain.AuditRetentionResult{}, nil
	}
	if now.IsZero() {
		now = s.now()
	}
	result := domain.AuditRetentionResult{}
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		checkpoints, err := loadCheckpoints(ctx, repos.Audit())
		if err != nil {
			return err
		}
		if len(checkpoints) == 0 {
			return nil
		}
		segments, err := repos.Audit().ListRetentionSegments(ctx)
		if err != nil {
			return err
		}
		deletedThrough := int64(0)
		if len(segments) > 0 {
			deletedThrough = segments[len(segments)-1].LastDeletedSequence
		}
		for index, checkpoint := range checkpoints {
			start := int64(1)
			if index > 0 {
				start = checkpoints[index-1].Sequence + 1
			}
			if start > checkpoint.Sequence || start <= deletedThrough {
				continue
			}
			result.EvaluatedCheckpoints++
			batch, err := recordsBetween(ctx, repos.Audit(), start, checkpoint.Sequence)
			if err != nil {
				return err
			}
			if len(batch) == 0 {
				continue
			}
			expired := true
			for _, record := range batch {
				if !s.expired(record, now) {
					expired = false
					break
				}
			}
			if !expired {
				break
			}
			id, err := s.newID()
			if err != nil {
				return err
			}
			segment := domain.AuditRetentionSegment{
				ID:                   id,
				FirstDeletedSequence: start,
				LastDeletedSequence:  checkpoint.Sequence,
				CheckpointID:         checkpoint.ID,
				LastDeletedHash:      checkpoint.EventHash,
				Reason:               "retention: every category in the checkpointed segment expired",
				DeletedAt:            now,
			}
			if err := repos.Audit().InsertRetentionSegment(ctx, segment); err != nil {
				return err
			}
			deleted, err := repos.Audit().DeleteAuditRange(ctx, start, checkpoint.Sequence)
			if err != nil {
				return err
			}
			result.DeletedEvents += deleted
			result.DeletedThroughSequence = checkpoint.Sequence
			result.Segments = append(result.Segments, segment)
			deletedThrough = checkpoint.Sequence
			if maxEvents > 0 && result.DeletedEvents >= maxEvents {
				break
			}
		}
		return nil
	})
	if err != nil {
		return domain.AuditRetentionResult{}, err
	}
	return result, nil
}

// RunCheckpointLoop creates due checkpoints until the context is cancelled. It never blocks a
// request path: an interval of zero uses one minute, and failures are logged and retried on the
// next tick.
func (s *Service) RunCheckpointLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, _, err := s.MaybeCheckpoint(ctx); err != nil {
				s.logger.Warn("periodic audit checkpoint failed", "error", err)
			}
		}
	}
}

// RunRetentionLoop removes complete expired checkpointed prefixes on a schedule. A zero
// interval returns immediately; a sweep error is logged and retried on the next tick.
func (s *Service) RunRetentionLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.sweepRetention(ctx, s.now()); err != nil {
				s.logger.Warn("periodic audit retention sweep failed", "error", err)
			}
		}
	}
}

func (s *Service) prepareEvent(event domain.AuditEvent) (domain.AuditEvent, error) {
	now := s.now()
	if event.ID == "" {
		id, err := s.newID()
		if err != nil {
			return domain.AuditEvent{}, err
		}
		event.ID = id
	}
	if len(event.ID) != 36 || strings.ToLower(event.ID) != event.ID {
		return domain.AuditEvent{}, fmt.Errorf("%w: audit event id must be a lowercase UUID", ErrInvalidRequest)
	}
	if event.Action == "" || len(event.Action) > 128 || !actionPattern.MatchString(event.Action) {
		return domain.AuditEvent{}, fmt.Errorf("%w: audit action must be a dotted lowercase identifier", ErrInvalidRequest)
	}
	if event.Actor.Principal.ID == "" || event.Actor.Principal.Kind == "" {
		return domain.AuditEvent{}, fmt.Errorf("%w: audit actor is required", ErrInvalidRequest)
	}
	if event.Actor.PrincipalKind == "" {
		event.Actor.PrincipalKind = event.Actor.Principal.Kind
	}
	if _, err := contract.ParsePrincipalKind(string(event.Actor.PrincipalKind)); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: %s", ErrInvalidRequest, err.Error())
	}
	if event.Actor.PrincipalKind == contract.PrincipalKindAgent &&
		(event.Actor.OwningUserID == nil || *event.Actor.OwningUserID == "") {
		return domain.AuditEvent{}, fmt.Errorf("%w: agent audit events must record the owning user", ErrInvalidRequest)
	}
	if event.Outcome == "" {
		event.Outcome = contract.AuditOutcomeUnknown
	}
	if _, err := contract.ParseAuditOutcome(string(event.Outcome)); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: %s", ErrInvalidRequest, err.Error())
	}
	if event.Sensitivity == "" {
		event.Sensitivity = contract.SensitivityInternal
	}
	if _, err := contract.ParseSensitivity(string(event.Sensitivity)); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: %s", ErrInvalidRequest, err.Error())
	}
	if event.Redaction.Profile == "" {
		event.Redaction.Profile = contract.RedactionProfileStandard
	}
	if _, err := contract.ParseRedactionProfile(string(event.Redaction.Profile)); err != nil {
		return domain.AuditEvent{}, fmt.Errorf("%w: %s", ErrInvalidRequest, err.Error())
	}
	if event.Transport == "" {
		event.Transport = domain.TransportInternal
	}
	for _, scope := range event.Target {
		if _, err := domain.NewResourceScope(scope.Type, scope.ID); err != nil {
			return domain.AuditEvent{}, fmt.Errorf("%w: audit target: %s", ErrInvalidRequest, err.Error())
		}
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = now
	}
	if event.RecordedAt.IsZero() {
		event.RecordedAt = now
	}
	event.OccurredAt = event.OccurredAt.UTC()
	event.RecordedAt = event.RecordedAt.UTC()
	sanitizedDetail, redaction := auditcore.RedactDetail(event.Detail)
	event.Detail = sanitizedDetail
	event.Redaction = mergeRedaction(event.Redaction, redaction)
	event.Integrity = domain.AuditIntegrity{}
	return event, nil
}

func mergeRedaction(existing domain.RedactionRecord, proof auditcore.Redaction) domain.RedactionRecord {
	existing.RulesApplied = append(existing.RulesApplied, proof.Rules...)
	existing.RedactedFields = append(existing.RedactedFields, proof.Paths...)
	existing.RedactedFieldCount += proof.Count
	existing.RulesApplied = uniqueRules(existing.RulesApplied)
	existing.RedactedFields = uniqueStrings(existing.RedactedFields)
	sort.Slice(existing.RulesApplied, func(i, j int) bool {
		return existing.RulesApplied[i] < existing.RulesApplied[j]
	})
	sort.Strings(existing.RedactedFields)
	if len(existing.RulesApplied) > 32 {
		existing.RulesApplied = existing.RulesApplied[:32]
	}
	if len(existing.RedactedFields) > 64 {
		existing.RedactedFields = existing.RedactedFields[:64]
	}
	if existing.Profile == "" {
		existing.Profile = contract.RedactionProfileStandard
	}
	return existing
}

func uniqueRules(values []contract.RedactionRule) []contract.RedactionRule {
	if len(values) == 0 {
		return []contract.RedactionRule{}
	}
	seen := make(map[contract.RedactionRule]struct{}, len(values))
	result := make([]contract.RedactionRule, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func (s *Service) expired(record auditcore.Record, now time.Time) bool {
	retain := s.retentionFor(record.Action)
	if retain <= 0 {
		return false
	}
	recordedAt, err := time.Parse(time.RFC3339Nano, record.RecordedAt)
	if err != nil {
		// A record whose time cannot be parsed is kept rather than deleted: retention
		// must never turn a corrupt timestamp into data loss.
		return false
	}
	return !recordedAt.Add(retain).After(now)
}

func (s *Service) retentionFor(action string) time.Duration {
	best := s.retention.Default
	bestLength := 0
	for _, category := range s.retention.Categories {
		for _, prefix := range category.ActionPrefixes {
			if strings.HasPrefix(action, prefix) && len(prefix) > bestLength {
				best = category.Retain
				bestLength = len(prefix)
			}
		}
	}
	return best
}

func validateRetention(policy domain.AuditRetentionPolicy) error {
	if policy.Default < 0 {
		return errors.New("audit: default retention must not be negative")
	}
	seen := make(map[string]struct{}, len(policy.Categories))
	for _, category := range policy.Categories {
		if strings.TrimSpace(category.Name) == "" {
			return errors.New("audit: retention category name is required")
		}
		if _, ok := seen[category.Name]; ok {
			return fmt.Errorf("audit: retention category %q is duplicated", category.Name)
		}
		seen[category.Name] = struct{}{}
		if category.Retain < 0 {
			return fmt.Errorf("audit: retention category %q must not be negative", category.Name)
		}
		for _, prefix := range category.ActionPrefixes {
			if prefix == "" {
				return fmt.Errorf("audit: retention category %q has an empty action prefix", category.Name)
			}
		}
	}
	return nil
}

func authorizeAuditRead(actor app.Actor) error {
	if actor.Principal.ID == "" || !actor.Principal.IsHuman() {
		return ErrForbidden
	}
	// A declared human role must hold the audit permission. A role-less actor is the
	// pre-#31 test/service shape; the instance-scope check below still fails it closed for
	// an Agent or a scoped caller.
	if actor.Role != "" && !actor.Can(domain.PermissionAuditRead) {
		return ErrForbidden
	}
	for _, scope := range actor.Scopes {
		if scope.Type == contract.ScopeTypeInstance {
			return nil
		}
	}
	return ErrForbidden
}

func authorizeAuditAdmin(actor app.Actor) error {
	return authorizeAuditRead(actor)
}

func sortDescending(order string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "desc":
		return true, nil
	case "asc":
		return false, nil
	default:
		return false, fmt.Errorf("%w: order must be asc or desc", ErrInvalidRequest)
	}
}

func loadCheckpoints(ctx context.Context, repository persistence.AuditRepository) ([]domain.AuditCheckpoint, error) {
	checkpoints := []domain.AuditCheckpoint{}
	after := int64(0)
	for {
		batch, err := repository.ListCheckpoints(ctx, after, 1000)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return checkpoints, nil
		}
		checkpoints = append(checkpoints, batch...)
		after = batch[len(batch)-1].Sequence
	}
}

func recordsBetween(ctx context.Context, repository persistence.AuditRepository, from, to int64) ([]auditcore.Record, error) {
	records := []auditcore.Record{}
	next := from
	for next <= to {
		batch, err := repository.AuditRecords(ctx, next, verifyBatchSize)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return records, nil
		}
		for _, record := range batch {
			if record.Sequence > to {
				return records, nil
			}
			records = append(records, record)
		}
		next = batch[len(batch)-1].Sequence + 1
	}
	return records, nil
}

func loadRecords(ctx context.Context, repository persistence.AuditRepository, from int64, maxEvents int) ([]auditcore.Record, bool, error) {
	records := []auditcore.Record{}
	if from < 1 {
		from = 1
	}
	for {
		batch, err := repository.AuditRecords(ctx, from, verifyBatchSize)
		if err != nil {
			return nil, false, err
		}
		if len(batch) == 0 {
			return records, false, nil
		}
		records = append(records, batch...)
		if len(records) > maxEvents {
			return records[:maxEvents], true, nil
		}
		from = batch[len(batch)-1].Sequence + 1
	}
}

func prefixBoundary(records []auditcore.Record, segments []domain.AuditRetentionSegment, head persistence.AuditHead) (string, bool) {
	if len(records) == 0 {
		return "", len(segments) > 0
	}
	first := records[0].Sequence
	if first == 1 {
		return "", false
	}
	for _, segment := range segments {
		if segment.LastDeletedSequence == first-1 {
			return segment.LastDeletedHash, true
		}
	}
	if head.LegacyThroughSequence > 0 && first == head.LegacyThroughSequence+1 {
		return head.LegacyHeadHash, false
	}
	return "", false
}

func setBreak(report *domain.AuditVerificationReport, issue *domain.AuditChainBreak) {
	report.Status = domain.AuditVerificationBroken
	if report.FirstBroken == nil {
		report.FirstBroken = issue
	}
}

func (s *Service) now() time.Time { return s.clock.Now().UTC() }

func formatTimestamp(value time.Time) string { return value.UTC().Format(timestampLayout) }

func domainCheckpoint(checkpoint auditcore.Checkpoint, createdAt time.Time) domain.AuditCheckpoint {
	return domain.AuditCheckpoint{
		ID:                     checkpoint.ID,
		Sequence:               checkpoint.Sequence,
		EventHash:              checkpoint.EventHash,
		PreviousCheckpointHash: checkpoint.PreviousCheckpointHash,
		Payload:                checkpoint.Payload,
		PayloadHash:            checkpoint.PayloadHash,
		Signature:              checkpoint.Signature,
		SignerKeyID:            checkpoint.KeyID,
		SignerAlgorithm:        checkpoint.Algorithm,
		SignerPublicKey:        checkpoint.PublicKey,
		CreatedAt:              createdAt,
		LegacyThroughSequence:  checkpoint.LegacyThroughSequence,
	}
}

func coreAnchorReceipt(receipt domain.AuditAnchorReceipt) auditcore.AnchorReceipt {
	return auditcore.AnchorReceipt{
		Name:       receipt.AnchorName,
		Status:     receipt.Status,
		Reference:  receipt.Reference,
		Detail:     receipt.Detail,
		AnchoredAt: formatTimestampValue(receipt.AnchoredAt),
	}
}

func formatTimestampValue(value *domain.Timestamp) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func coreCheckpoint(checkpoint domain.AuditCheckpoint) auditcore.Checkpoint {
	return auditcore.Checkpoint{
		ID:                     checkpoint.ID,
		Sequence:               checkpoint.Sequence,
		EventHash:              checkpoint.EventHash,
		PreviousCheckpointHash: checkpoint.PreviousCheckpointHash,
		Payload:                checkpoint.Payload,
		PayloadHash:            checkpoint.PayloadHash,
		Signature:              checkpoint.Signature,
		KeyID:                  checkpoint.SignerKeyID,
		Algorithm:              checkpoint.SignerAlgorithm,
		PublicKey:              checkpoint.SignerPublicKey,
		CreatedAt:              formatTimestamp(checkpoint.CreatedAt),
		LegacyThroughSequence:  checkpoint.LegacyThroughSequence,
	}
}
