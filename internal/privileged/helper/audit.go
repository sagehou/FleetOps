package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// Audit journal.
//
// Every attempt — accepted, refused, executed, failed or uncertain — is appended to a
// root-owned journal before the helper answers. The journal is the helper's own record of
// what it did: the Control Plane audit chain records the task transition, and the two join on
// the task id and the request id this record carries.
//
// Two orderings are deliberate:
//
//  1. The "accepted" record is written before the host call. An operation the helper could not
//     record is refused with ReasonAuditUnavailable, so a privileged side effect can never be
//     the only trace of what happened.
//  2. The journal is append-only and fsynced per record. A truncated tail after a crash is
//     visible; a rewritten middle is not something this helper ever does.

// AuditRecord is one journal line.
type AuditRecord struct {
	OccurredAt string `json:"occurred_at"`
	AuditID    string `json:"audit_id"`
	// Phase is "accepted" (written before the host call) or "result" (written after it).
	Phase string `json:"phase"`
	// Outcome is the decision: "accepted", "ok", "denied", "failed" or "uncertain".
	Outcome    string `json:"outcome"`
	ReasonCode string `json:"reason_code,omitempty"`
	Detail     string `json:"detail,omitempty"`
	// RequestID is the caller's correlation id; TaskID and StepID identify the approved work.
	RequestID                 string `json:"request_id,omitempty"`
	TaskID                    string `json:"task_id,omitempty"`
	StepID                    string `json:"step_id,omitempty"`
	Attempt                   int64  `json:"attempt,omitempty"`
	SubOperation              int64  `json:"sub_operation,omitempty"`
	ConfirmationID            string `json:"confirmation_id,omitempty"`
	ConfirmationBindingDigest string `json:"confirmation_binding_digest,omitempty"`
	ConfirmationExpiresAt     string `json:"confirmation_expires_at,omitempty"`
	PlanFingerprint           string `json:"plan_fingerprint,omitempty"`
	PlanBindingDigest         string `json:"plan_binding_digest,omitempty"`
	ImpactDigest              string `json:"impact_digest,omitempty"`
	ImpactGraphVersion        string `json:"impact_graph_version,omitempty"`
	ParametersHash            string `json:"parameters_hash,omitempty"`
	// Caller identity: the kernel-attested peer plus the signed Agent identity.
	PeerUID   uint32 `json:"peer_uid"`
	PeerGID   uint32 `json:"peer_gid"`
	PeerPID   int32  `json:"peer_pid"`
	AgentID   string `json:"agent_id,omitempty"`
	NodeID    string `json:"node_id,omitempty"`
	KeyID     string `json:"key_fingerprint,omitempty"`
	Operation string `json:"operation,omitempty"`
	// Target identifies the object: kind, concrete id, resolved display name and approved
	// stable Resource identity.
	TargetKind string `json:"target_kind,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	TargetName string `json:"target_name,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	// Drop-in audit fields. They identify the file and the two versions by digest; content is
	// never written to the journal.
	DropinName   string `json:"dropin_name,omitempty"`
	DropinPath   string `json:"dropin_path,omitempty"`
	BeforeSHA256 string `json:"before_sha256,omitempty"`
	AfterSHA256  string `json:"after_sha256,omitempty"`
	NonceDigest  string `json:"nonce_sha256,omitempty"`
	RequestHash  string `json:"request_sha256,omitempty"`
	// DurationMillis is the measured host-call duration for a result record.
	DurationMillis int64 `json:"duration_ms"`
	// HelperVersion identifies the binary that took the decision.
	HelperVersion string `json:"helper_version,omitempty"`
}

// AuditSink records one attempt.
//
// A sink error is not advisory: the helper refuses an operation it cannot record.
type AuditSink interface {
	// Wrapping a journal must preserve its restart protection.
	reserveInvocation(digest string, expires, now time.Time) error
	// reserveConfirmation persists consumption of one single-use write confirmation before any
	// host call, independent of log rotation and process restart.
	reserveConfirmation(confirmationID, bindingDigest string, expires, now time.Time) error
	Record(ctx context.Context, record AuditRecord) error
}

// JournalConfig configures the file-backed audit sink.
type JournalConfig struct {
	// Path is the journal file. Required.
	Path string
	// MaxBytes bounds one journal file. Zero uses DefaultJournalMaxBytes. When the bound is
	// reached the file is rotated to Path+".1" (replacing the previous rotation) and a fresh
	// file is started, so neither disk usage nor a rewrite of history is unbounded.
	MaxBytes int64
}

// DefaultJournalMaxBytes bounds one journal file.
const DefaultJournalMaxBytes = 16 << 20

// Journal is the append-only JSONL audit sink.
type Journal struct {
	path     string
	maxBytes int64

	mu   sync.Mutex
	file *os.File
	size int64
}

var _ AuditSink = (*Journal)(nil)

// OpenJournal opens (or creates) the journal and refuses a path that is not a regular file.
//
// The file is created 0600 and never truncated: an existing journal is appended to, so a
// restart cannot erase the evidence of what happened before it.
func OpenJournal(config JournalConfig) (*Journal, error) {
	path := config.Path
	if path == "" {
		return nil, errors.New("helper: the audit journal path is required")
	}
	maxBytes := config.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultJournalMaxBytes
	}
	directory := filepath.Dir(path)
	if directory != "." && directory != "" {
		if err := os.MkdirAll(directory, 0o750); err != nil {
			return nil, fmt.Errorf("helper: create the audit journal directory: %w", err)
		}
	}
	journal := &Journal{path: path, maxBytes: maxBytes}
	if err := journal.open(); err != nil {
		return nil, err
	}
	return journal, nil
}

// open opens the journal in append mode and records the current size.
func (j *Journal) open() error {
	file, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("helper: open the audit journal: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("helper: inspect the audit journal: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		_ = file.Close()
		return fmt.Errorf("helper: %s is accessible by group or others; expected 0600", j.path)
	}
	j.file = file
	j.size = info.Size()
	return nil
}

// Record appends one record and fsyncs it.
func (j *Journal) Record(_ context.Context, record AuditRecord) error {
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("helper: encode the audit record: %w", err)
	}
	line = append(line, '\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return errors.New("helper: the audit journal is closed")
	}
	if j.size+int64(len(line)) > j.maxBytes {
		if err := j.rotate(); err != nil {
			return err
		}
	}
	if _, err := j.file.Write(line); err != nil {
		return fmt.Errorf("helper: write the audit record: %w", err)
	}
	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("helper: sync the audit record: %w", err)
	}
	j.size += int64(len(line))
	return nil
}

// rotate replaces the previous rotation with the current file and starts a new one.
func (j *Journal) rotate() error {
	if j.file != nil {
		if err := j.file.Close(); err != nil {
			return fmt.Errorf("helper: close the audit journal: %w", err)
		}
		j.file = nil
	}
	if err := os.Rename(j.path, j.path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("helper: rotate the audit journal: %w", err)
	}
	return j.open()
}

// Close closes the journal.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	return err
}

// MemoryAudit is an in-memory audit sink for tests.
type MemoryAudit struct {
	mu            sync.Mutex
	records       []AuditRecord
	confirmations map[string]time.Time
	// Err, when set, is returned by every Record call. It is how a test proves that an
	// unfinishable audit record prevents the operation.
	Err error
}

var _ AuditSink = (*MemoryAudit)(nil)

// MemoryAudit is test-only. The server still checks its in-memory nonce cache.
func (*MemoryAudit) reserveInvocation(string, time.Time, time.Time) error { return nil }

// reserveConfirmation tracks consumed confirmation ids for in-memory helper tests.
func (m *MemoryAudit) reserveConfirmation(confirmationID, bindingDigest string, expires, _ time.Time) error {
	if confirmationID == "" || bindingDigest == "" {
		return protocol.ErrAuditUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.confirmations == nil {
		m.confirmations = make(map[string]time.Time)
	}
	if _, exists := m.confirmations[confirmationID]; exists {
		return protocol.ErrConfirmationReplayed
	}
	m.confirmations[confirmationID] = expires
	return nil
}

// Record appends one record.
func (m *MemoryAudit) Record(_ context.Context, record AuditRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	m.records = append(m.records, record)
	return nil
}

// Records returns a copy of the recorded entries in call order.
func (m *MemoryAudit) Records() []AuditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AuditRecord(nil), m.records...)
}

// SetError replaces the sink error. A test uses it to fail only the result record.
func (m *MemoryAudit) SetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Err = err
}
