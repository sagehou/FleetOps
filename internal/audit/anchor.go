package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Anchor publishes a signed checkpoint outside the audit database.
//
// The interface is the seam for an RFC 3161 timestamp authority or a remote object store.
// Issue #33 deliberately ships only a no-op and a local file implementation: a third-party
// service must not become a deployment requirement, and an unreachable anchor must never
// prevent a local audit record from being committed.
type Anchor interface {
	Name() string
	// Anchor publishes checkpoint. Returning an error means the external copy is not
	// confirmed; the local checkpoint and every audit event remain durable.
	Anchor(ctx context.Context, checkpoint Checkpoint) (AnchorReceipt, error)
	// Verify checks that the external copy still matches the signed checkpoint.
	Verify(ctx context.Context, checkpoint Checkpoint, receipt AnchorReceipt) error
}

// AnchorReceipt is the durable result of one anchor attempt.
type AnchorReceipt struct {
	Name       string
	Status     string
	Reference  string
	Detail     string
	AnchoredAt string
}

// Anchor status values mirror domain.AuditAnchorStatus without making the pure audit package
// import the domain aggregate for a string constant.
const (
	AnchorStatusPending  = "pending"
	AnchorStatusAnchored = "anchored"
	AnchorStatusFailed   = "failed"
	AnchorStatusDisabled = "disabled"
)

// NoopAnchor is the explicit "no external anchor configured" implementation.
//
// It records a disabled receipt instead of pretending the checkpoint was anchored. A disabled
// anchor is not a failure: the local chain and its signed checkpoints remain verifiable.
type NoopAnchor struct{}

// Name identifies the anchor in a receipt.
func (NoopAnchor) Name() string { return "disabled" }

// Anchor returns a disabled receipt.
func (NoopAnchor) Anchor(context.Context, Checkpoint) (AnchorReceipt, error) {
	return AnchorReceipt{
		Name:   "disabled",
		Status: AnchorStatusDisabled,
		Detail: "no external anchor is configured",
	}, nil
}

// Verify accepts a disabled receipt; there is nothing external to compare.
func (NoopAnchor) Verify(context.Context, Checkpoint, AnchorReceipt) error { return nil }

// FileAnchor appends signed checkpoints to a 0600 file outside the SQLite database.
//
// It is a local external artefact, not a trusted timestamp. Its value is that the checkpoint
// survives a database restore or a deleted row, and that the exact signed bytes can be handed
// to an actual timestamp authority later. The file format is one JSON document per line so an
// append never rewrites earlier evidence.
type FileAnchor struct {
	Path string

	mu sync.Mutex
}

// NewFileAnchor returns a file anchor at path.
func NewFileAnchor(path string) *FileAnchor { return &FileAnchor{Path: path} }

// Name identifies the anchor in a receipt.
func (a *FileAnchor) Name() string { return "file" }

// Anchor appends the checkpoint and fsyncs the file.
func (a *FileAnchor) Anchor(ctx context.Context, checkpoint Checkpoint) (AnchorReceipt, error) {
	if a == nil || strings.TrimSpace(a.Path) == "" {
		return AnchorReceipt{}, errors.New("audit file anchor path is required")
	}
	if err := ctx.Err(); err != nil {
		return AnchorReceipt{}, err
	}
	record := fileAnchorRecord{
		SchemaVersion: SchemaVersion,
		AnchoredAt:    time.Now().UTC().Format(time.RFC3339Nano),
		Checkpoint:    checkpoint,
	}
	line, err := json.Marshal(record)
	if err != nil {
		return AnchorReceipt{}, fmt.Errorf("encode audit anchor record: %w", err)
	}
	line = append(line, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(a.Path), 0o700); err != nil {
		return AnchorReceipt{}, fmt.Errorf("create audit anchor directory: %w", err)
	}
	file, err := os.OpenFile(a.Path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return AnchorReceipt{}, fmt.Errorf("open audit anchor file: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, statErr := file.Stat()
	if statErr != nil {
		return AnchorReceipt{}, fmt.Errorf("inspect audit anchor file: %w", statErr)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return AnchorReceipt{}, fmt.Errorf("audit anchor file %s is accessible by group or others; expected 0600", a.Path)
	}
	if _, err := file.Write(line); err != nil {
		return AnchorReceipt{}, fmt.Errorf("append audit anchor record: %w", err)
	}
	if err := file.Sync(); err != nil {
		return AnchorReceipt{}, fmt.Errorf("flush audit anchor record: %w", err)
	}
	return AnchorReceipt{
		Name:       a.Name(),
		Status:     AnchorStatusAnchored,
		Reference:  fmt.Sprintf("%s#%s", a.Path, checkpoint.ID),
		Detail:     "signed checkpoint appended to the local anchor file",
		AnchoredAt: record.AnchoredAt,
	}, nil
}

// Verify finds the checkpoint in the anchor file and compares the signed bytes.
func (a *FileAnchor) Verify(ctx context.Context, checkpoint Checkpoint, _ AnchorReceipt) error {
	if a == nil || strings.TrimSpace(a.Path) == "" {
		return errors.New("audit file anchor path is required")
	}
	file, err := os.Open(a.Path)
	if err != nil {
		return fmt.Errorf("open audit anchor file: %w", err)
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var record fileAnchorRecord
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return fmt.Errorf("decode audit anchor record: %w", err)
		}
		if record.Checkpoint.ID != checkpoint.ID {
			continue
		}
		if record.Checkpoint.Payload != checkpoint.Payload ||
			record.Checkpoint.PayloadHash != checkpoint.PayloadHash ||
			record.Checkpoint.Signature != checkpoint.Signature {
			return errors.New("external audit anchor does not match the local signed checkpoint")
		}
		return nil
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read audit anchor file: %w", err)
	}
	return fmt.Errorf("checkpoint %s is not present in the external anchor file", checkpoint.ID)
}

type fileAnchorRecord struct {
	SchemaVersion int        `json:"schema_version"`
	AnchoredAt    string     `json:"anchored_at"`
	Checkpoint    Checkpoint `json:"checkpoint"`
}
