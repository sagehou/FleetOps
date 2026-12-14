package mcpcompat

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagehou/FleetOps/internal/mcp"
)

// TestCompatibilityServesPromptsAndCompletion proves the 2025-11-25 adapter translates the
// newly implemented read methods instead of refusing them, and that they spend read quota
// exactly once.
func TestCompatibilityServesPromptsAndCompletion(t *testing.T) {
	t.Parallel()

	limiter := &classLimiter{}
	adapter, core := newAdapter(t, Config{RateLimiter: limiter})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	promptList, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": map[string]any{},
	})
	if err != nil {
		t.Fatalf("marshal prompts/list: %v", err)
	}
	result := adapter.Handle(context.Background(), actor, promptList, session, "request-prompts-list")
	if result.Status != 200 || result.Body == nil {
		t.Fatalf("prompts/list = %+v, want 200 with a body", result)
	}

	promptGet, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "prompts/get",
		"params": map[string]any{"name": mcp.PromptDiagnoseNode, "arguments": map[string]any{"node_id": "n1"}},
	})
	if err != nil {
		t.Fatalf("marshal prompts/get: %v", err)
	}
	result = adapter.Handle(context.Background(), actor, promptGet, session, "request-prompts-get")
	if result.Status != 200 || result.Body == nil {
		t.Fatalf("prompts/get = %+v, want 200 with a body", result)
	}

	completion, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "completion/complete",
		"params": map[string]any{
			"ref":      map[string]any{"type": "ref/tool", "name": mcp.ToolListNodes},
			"argument": map[string]any{"name": "status", "value": ""},
		},
	})
	if err != nil {
		t.Fatalf("marshal completion/complete: %v", err)
	}
	result = adapter.Handle(context.Background(), actor, completion, session, "request-completion")
	if result.Status != 200 || result.Body == nil {
		t.Fatalf("completion/complete = %+v, want 200 with a body", result)
	}

	if len(core.calls) != 3 {
		t.Fatalf("core calls = %d, want 3 (prompts/list, prompts/get, completion/complete)", len(core.calls))
	}
	if core.calls[1].Name != mcp.PromptDiagnoseNode {
		t.Errorf("prompts/get routing name = %q, want %q", core.calls[1].Name, mcp.PromptDiagnoseNode)
	}
	if core.calls[2].Method != "completion/complete" {
		t.Errorf("completion method = %q, want completion/complete", core.calls[2].Method)
	}
	for _, call := range core.calls {
		if !call.SkipRateLimit {
			t.Errorf("%s would spend the quota a second time in the core", call.Method)
		}
	}
	// initialize + the three translated calls.
	if len(limiter.classes) != 4 {
		t.Fatalf("rate classes = %v, want 4 entries", limiter.classes)
	}
	for _, class := range limiter.classes[1:] {
		if class != mcp.RateClassRead {
			t.Errorf("translated read spent %s, want read", class)
		}
	}
}

// TestCompatibilityRefusesDeprecatedPromptCapabilities proves a capability this profile does
// not serve is still a method-not-found rather than a silent empty result.
func TestCompatibilityRefusesDeprecatedPromptCapabilities(t *testing.T) {
	t.Parallel()

	adapter, core := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)
	body := []byte(`{"jsonrpc":"2.0","id":6,"method":"logging/setLevel","params":{"level":"debug"}}`)
	result := adapter.Handle(context.Background(), actor, body, session, "request-logging")
	if result.Status != 404 || result.Body == nil || result.Body.Error == nil || result.Body.Error.Code != -32601 {
		t.Fatalf("logging/setLevel = %+v, want 404 -32601", result)
	}
	if len(core.calls) != 0 {
		t.Errorf("a deprecated method reached the core: %+v", core.calls)
	}
}
