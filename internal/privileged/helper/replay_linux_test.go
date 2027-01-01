//go:build linux

package helper

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

func TestHelperDurableReplayBoundary(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	now := time.Now().UTC()
	expiry := now.Add(time.Minute)
	digest := strings.Repeat("a", 64)
	results := make(chan error, 8)
	for range cap(results) {
		go func() {
			// Separate opens exercise the filesystem lock, not a shared mutex.
			j := &Journal{path: path}
			results <- j.reserveInvocation(digest, expiry, now)
		}()
	}
	var wins int
	for range cap(results) {
		err := <-results
		if err == nil {
			wins++
		} else if !errors.Is(err, protocol.ErrNonceReplayed) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("durable reservation winners = %d", wins)
	}
	j := &Journal{path: path}
	last := expiry.Add(protocol.MaxClockSkew)
	if err := j.reserveInvocation(digest, last.Add(time.Minute), last); !errors.Is(err, protocol.ErrNonceReplayed) {
		t.Fatalf("reservation released at the inclusive clock boundary: %v", err)
	}
	if err := j.reserveInvocation(digest, last.Add(time.Minute), last.Add(time.Nanosecond)); err != nil {
		t.Fatalf("expired marker not reclaimed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(path+".replay", "malformed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := j.reserveInvocation(strings.Repeat("b", 64), last.Add(time.Minute), last); !errors.Is(err, protocol.ErrAuditUnavailable) {
		t.Fatalf("corrupt replay state accepted: %v", err)
	}
}

func TestHelperDurableConfirmationBoundary(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	now := time.Now().UTC()
	expiry := now.Add(30 * time.Second)
	digest := "sha256:" + strings.Repeat("a", 64)
	results := make(chan error, 8)
	for range cap(results) {
		go func() {
			j := &Journal{path: path}
			results <- j.reserveConfirmation("confirmation-1", digest, expiry, now)
		}()
	}
	var wins int
	for range cap(results) {
		err := <-results
		if err == nil {
			wins++
		} else if !errors.Is(err, protocol.ErrConfirmationReplayed) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("durable confirmation winners = %d, want 1", wins)
	}
	j := &Journal{path: path}
	otherDigest := "sha256:" + strings.Repeat("b", 64)
	if err := j.reserveConfirmation("confirmation-1", otherDigest, expiry, now); !errors.Is(err, protocol.ErrConfirmationReplayed) {
		t.Fatalf("same confirmation id with another binding was accepted: %v", err)
	}
	last := expiry.Add(protocol.MaxClockSkew)
	if err := j.reserveConfirmation("confirmation-1", digest, last.Add(time.Minute), last); !errors.Is(err, protocol.ErrConfirmationReplayed) {
		t.Fatalf("confirmation released at the inclusive clock boundary: %v", err)
	}
	if err := j.reserveConfirmation("confirmation-1", digest, last.Add(time.Hour), last.Add(time.Nanosecond)); !errors.Is(err, protocol.ErrConfirmationReplayed) {
		t.Fatalf("expired confirmation id was reusable with a fresh expiry: %v", err)
	}
	if err := j.reserveConfirmation("", digest, expiry, now); !errors.Is(err, protocol.ErrAuditUnavailable) {
		t.Fatalf("empty confirmation id accepted: %v", err)
	}
	if err := j.reserveConfirmation("confirmation-2", "not-a-digest", expiry, now); !errors.Is(err, protocol.ErrAuditUnavailable) {
		t.Fatalf("malformed confirmation binding accepted: %v", err)
	}
	if err := os.WriteFile(filepath.Join(path+".confirmations", "malformed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := j.reserveConfirmation("confirmation-3", digest, expiry, now); !errors.Is(err, protocol.ErrAuditUnavailable) {
		t.Fatalf("corrupt confirmation state accepted: %v", err)
	}
}
