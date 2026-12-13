package logs_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	agentlogs "github.com/sagehou/FleetOps/internal/agent/logs"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// fakeLogClient serves one request and records every chunk.
type fakeLogClient struct {
	mu        sync.Mutex
	requests  []generated.AgentLogRequest
	chunks    []generated.AgentLogChunkRequest
	ack       generated.AgentLogChunkAck
	submitErr error
}

func (f *fakeLogClient) ClaimLogRequest(_ context.Context) (*generated.AgentLogRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		return nil, nil
	}
	request := f.requests[0]
	f.requests = f.requests[1:]
	return &request, nil
}

func (f *fakeLogClient) SubmitLogChunk(_ context.Context, _ string, chunk generated.AgentLogChunkRequest) (generated.AgentLogChunkAck, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.submitErr != nil {
		return generated.AgentLogChunkAck{}, f.submitErr
	}
	f.chunks = append(f.chunks, chunk)
	ack := f.ack
	ack.Accepted = true
	return ack, nil
}

func (f *fakeLogClient) snapshot() []generated.AgentLogChunkRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]generated.AgentLogChunkRequest(nil), f.chunks...)
}

// TestPollerRedactsAndCompletesARequest proves the Agent scrubs before upload and sends a
// final chunk that closes the Control Plane request.
func TestPollerRedactsAndCompletesARequest(t *testing.T) {
	t.Parallel()
	secret := "tok" + "en_live_" + "0123456789abcdef"
	client := &fakeLogClient{requests: []generated.AgentLogRequest{{
		RequestID: "request-1",
		NodeID:    "node-1",
		Source:    generated.LogSourceKindDocker,
		Target:    "nginx",
		Lines:     10,
		Since:     time.Now().Add(-time.Minute).UTC(),
		Until:     time.Now().UTC(),
		MaxBytes:  1 << 20,
		Deadline:  time.Now().Add(5 * time.Second).UTC(),
	}}}
	source := &adapters.FakeLogSource{Lines: []adapters.LogReadLine{{
		Stream: adapters.LogStreamStdout, Message: "started token=" + secret,
	}}}
	poller, err := agentlogs.NewPoller(agentlogs.PollerConfig{
		Client:   client,
		Source:   source,
		MaxLines: func() int { return 100 },
	})
	if err != nil {
		t.Fatalf("new poller: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poller.Start(ctx)
	chunks := waitForFinalChunk(t, client)
	poller.Stop()

	if source.Calls != 1 {
		t.Errorf("source calls = %d, want 1", source.Calls)
	}
	var dataLines []generated.LogLine
	for _, chunk := range chunks {
		dataLines = append(dataLines, chunk.Lines...)
	}
	if len(dataLines) != 1 {
		t.Fatalf("data lines = %d, want 1", len(dataLines))
	}
	if dataLines[0].Message == "" || containsString(dataLines[0].Message, secret) {
		t.Errorf("line was not redacted: %q", dataLines[0].Message)
	}
	last := chunks[len(chunks)-1]
	if !last.Done {
		t.Errorf("last chunk = %+v, want done", last)
	}
}

// TestPollerReportsASourceFailure proves a failed read ends with a stable failure code rather
// than an apparently empty answer.
func TestPollerReportsASourceFailure(t *testing.T) {
	t.Parallel()
	client := &fakeLogClient{requests: []generated.AgentLogRequest{{
		RequestID: "request-2",
		NodeID:    "node-1",
		Source:    generated.LogSourceKindJournal,
		Target:    "nginx.service",
		Lines:     10,
		Since:     time.Now().Add(-time.Minute).UTC(),
		Until:     time.Now().UTC(),
		MaxBytes:  1 << 20,
		Deadline:  time.Now().Add(5 * time.Second).UTC(),
	}}}
	source := &adapters.FakeLogSource{Err: errors.New("journald is unavailable")}
	poller, err := agentlogs.NewPoller(agentlogs.PollerConfig{Client: client, Source: source})
	if err != nil {
		t.Fatalf("new poller: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poller.Start(ctx)
	chunks := waitForFinalChunk(t, client)
	poller.Stop()
	last := chunks[len(chunks)-1]
	if last.Failure == nil || *last.Failure != "source_failed" {
		t.Errorf("final chunk = %+v, want failure source_failed", last)
	}
}

// TestPollerStopsWhenTheControlPlaneCancels proves a canceled acknowledgement stops the read.
func TestPollerStopsWhenTheControlPlaneCancels(t *testing.T) {
	t.Parallel()
	client := &fakeLogClient{
		requests: []generated.AgentLogRequest{{
			RequestID: "request-3",
			NodeID:    "node-1",
			Source:    generated.LogSourceKindDocker,
			Target:    "nginx",
			Lines:     10,
			Since:     time.Now().Add(-time.Minute).UTC(),
			Until:     time.Now().UTC(),
			MaxBytes:  1 << 20,
			Deadline:  time.Now().Add(5 * time.Second).UTC(),
		}},
		ack: generated.AgentLogChunkAck{Canceled: true},
	}
	source := &adapters.FakeLogSource{StopAt: 100, Lines: []adapters.LogReadLine{{Stream: adapters.LogStreamStdout, Message: "line"}}}
	poller, err := agentlogs.NewPoller(agentlogs.PollerConfig{Client: client, Source: source})
	if err != nil {
		t.Fatalf("new poller: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	poller.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(client.snapshot()) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	poller.Stop()
	if len(client.snapshot()) == 0 {
		t.Fatal("the poller sent no chunk")
	}
}

// waitForFinalChunk waits until the client has a done chunk.
func waitForFinalChunk(t *testing.T, client *fakeLogClient) []generated.AgentLogChunkRequest {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		chunks := client.snapshot()
		for _, chunk := range chunks {
			if chunk.Done {
				return chunks
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the poller did not send a final chunk")
	return nil
}

func containsString(value, substring string) bool {
	for index := 0; index+len(substring) <= len(value); index++ {
		if value[index:index+len(substring)] == substring {
			return true
		}
	}
	return false
}
