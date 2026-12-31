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
