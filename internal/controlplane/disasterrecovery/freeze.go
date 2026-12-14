package disasterrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/idgen"
)

// freezeDocument is the durable marker a write freeze leaves behind.
type freezeDocument struct {
	Token     string `json:"token"`
	StartedAt string `json:"started_at"`
	ProcessID int    `json:"process_id"`
	Reason    string `json:"reason,omitempty"`
}

// FileWriteGate freezes and resumes application writes with a durable marker.
//
// It is the concrete "stop writes / resume writes" hook for the disaster-recovery workflow. The
// Control Plane HTTP adapter reads the same marker and rejects mutating requests while it exists,
// so the freeze is a real write gate rather than a log line. It never holds the database write lock
// and never deletes a production file; a marker is removed only by ResumeWrites.
type FileWriteGate struct {
	path string
}

// NewFileWriteGate validates the marker path and returns a stopped gate.
func NewFileWriteGate(path string) (*FileWriteGate, error) {
	absolute, err := cleanAbsolute(path)
	if err != nil {
		return nil, newErrorf(domain.DRCodeInvalidConfiguration, "write-freeze marker: %v", err)
	}
	if absolute == string(filepath.Separator) {
		return nil, newErrorf(domain.DRCodeInvalidConfiguration, "write-freeze marker must not be a filesystem root")
	}
	return &FileWriteGate{path: absolute}, nil
}

// StopWrites creates the freeze marker and returns its token and evidence.
func (g *FileWriteGate) StopWrites(ctx context.Context) (string, map[string]any, error) {
	if _, err := os.Stat(g.path); err == nil {
		return "", nil, newErrorf(domain.DRCodeFreezeFailed, "a write freeze is already active at %s", g.path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", nil, newErrorf(domain.DRCodeFreezeFailed, "inspect write-freeze marker %s: %v", g.path, err)
	}
	token, err := idgen.UUID()
	if err != nil {
		return "", nil, newErrorf(domain.DRCodeInternal, "generate freeze token: %v", err)
	}
	document := freezeDocument{
		Token:     token,
		StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ProcessID: os.Getpid(),
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return "", nil, newErrorf(domain.DRCodeInternal, "encode write-freeze marker: %v", err)
	}
	file, err := os.OpenFile(g.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", nil, newErrorf(domain.DRCodeFreezeFailed, "a write freeze is already active at %s", g.path)
		}
		return "", nil, newErrorf(domain.DRCodeFreezeFailed, "create write-freeze marker %s: %v", g.path, err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		_ = os.Remove(g.path)
		return "", nil, newErrorf(domain.DRCodeFreezeFailed, "write write-freeze marker %s: %v", g.path, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(g.path)
		return "", nil, newErrorf(domain.DRCodeFreezeFailed, "sync write-freeze marker %s: %v", g.path, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(g.path)
		return "", nil, newErrorf(domain.DRCodeFreezeFailed, "close write-freeze marker %s: %v", g.path, err)
	}
	return token, map[string]any{
		"freeze_file": g.path,
		"token":       token,
		"process_id":  document.ProcessID,
		"frozen_at":   document.StartedAt,
	}, nil
}

// ResumeWrites removes the freeze marker. A marker that is already absent is reported as resumed,
// so an operator who removed it during a hang is not treated as a second failure.
func (g *FileWriteGate) ResumeWrites(ctx context.Context, token string) (map[string]any, error) {
	if strings.TrimSpace(token) == "" {
		return nil, newErrorf(domain.DRCodeResumeFailed, "a freeze token is required to resume writes")
	}
	encoded, err := os.ReadFile(g.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"already_resumed": true}, nil
	}
	if err != nil {
		return nil, newErrorf(domain.DRCodeResumeFailed, "read write-freeze marker %s: %v", g.path, err)
	}
	var document freezeDocument
	if err := json.Unmarshal(encoded, &document); err != nil {
		return nil, newErrorf(domain.DRCodeResumeFailed, "decode write-freeze marker %s: %v", g.path, err)
	}
	if document.Token != token {
		return nil, newErrorf(domain.DRCodeResumeFailed,
			"freeze token %q does not match the active freeze at %s", token, g.path)
	}
	if err := os.Remove(g.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, newErrorf(domain.DRCodeResumeFailed, "remove write-freeze marker %s: %v", g.path, err)
	}
	return map[string]any{
		"resumed_at": time.Now().UTC().Format(time.RFC3339Nano),
	}, nil
}

// ParseFreezeToken reads the token from a freeze marker without removing it. The HTTP adapter uses
// it to report the freezing workflow without trusting the marker's contents.
func ParseFreezeToken(path string) (string, error) {
	absolute, err := cleanAbsolute(path)
	if err != nil {
		return "", fmt.Errorf("resolve freeze marker: %w", err)
	}
	encoded, err := os.ReadFile(absolute)
	if err != nil {
		return "", err
	}
	var document freezeDocument
	if err := json.Unmarshal(encoded, &document); err != nil {
		return "", err
	}
	return document.Token, nil
}
