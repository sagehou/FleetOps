package mcp_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// fakeSkillService is the narrow Skill service used by the MCP surface tests.
type fakeSkillService struct {
	app.SkillService
	views       []app.SkillInstallView
	invocation  domain.SkillInvocation
	listCalls   int
	invokeCalls int
}

func (f *fakeSkillService) ListSkills(_ context.Context, _ app.Actor, _ app.SkillFilter, page app.PageRequest) (app.ListResult[app.SkillInstallView], error) {
	f.listCalls++
	return app.ListResult[app.SkillInstallView]{
		Items: f.views, Page: app.Page{Limit: page.Limit},
	}, nil
}

func (f *fakeSkillService) InvokeSkill(_ context.Context, _ app.Actor, _ app.SkillInvokeInput) (domain.SkillInvocation, error) {
	f.invokeCalls++
	if f.invocation.Name == "" {
		return domain.SkillInvocation{}, app.NewAuthError(app.AuthCodePermissionDenied, "the Skill service refused the invocation")
	}
	return f.invocation, nil
}

type mcpTestDenials struct {
	mu      sync.Mutex
	reasons []string
}

func (d *mcpTestDenials) RecordDenial(_ context.Context, _ app.Actor, _ []domain.ResourceScope, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reasons = append(d.reasons, reason)
	return nil
}

func (d *mcpTestDenials) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.reasons...)
}

func mcpSkillActor(permissions ...domain.Permission) app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "skill-actor"},
		Permissions: permissions,
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
		Transport:   domain.TransportMCP,
	}
}

func mcpSkillView() app.SkillInstallView {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	return app.SkillInstallView{
		Skill: domain.Skill{
			ID: "00000000-0000-4000-8000-000000000101", Name: "node-triage",
			TemplateKind: domain.SkillTemplateInstance, Description: "Read-only triage guidance.",
			CreatedAt: now, UpdatedAt: now,
		},
		Install: domain.SkillInstall{
			ID:      "00000000-0000-4000-8000-000000000102",
			SkillID: "00000000-0000-4000-8000-000000000101", SkillName: "node-triage",
			Scope: domain.SkillInstallScopeGlobal, InstallPath: "/tmp/skill",
			RevisionID: "00000000-0000-4000-8000-000000000103", Version: "1.0.0",
			ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Status:        domain.SkillInstallStatusInstalled, InstalledAt: now, UpdatedAt: now,
		},
		Revision: domain.SkillRevision{
			ID: "00000000-0000-4000-8000-000000000103", SkillID: "00000000-0000-4000-8000-000000000101",
			Version: "1.0.0", Source: domain.SkillSource{Kind: domain.SkillSourceBundle},
			ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Declaration: domain.SkillDeclaration{
				Schema: domain.SkillSchemaV1, Name: "node-triage", Version: "1.0.0",
				Entry: "SKILL.md", Files: map[string]string{"SKILL.md": "# Triage"},
			},
			InstalledAt: now, InstalledBy: domain.Principal{Kind: contract.PrincipalKindUser, ID: "owner"},
		},
	}
}

// TestSkillMCPToolsFollowPermissionsAndRateClass covers the two read-only Skill tools, their
// advertised annotations and the permission gate.
func TestSkillMCPToolsFollowPermissionsAndRateClass(t *testing.T) {
	t.Parallel()

	skills := &fakeSkillService{
		views: []app.SkillInstallView{mcpSkillView()},
		invocation: domain.SkillInvocation{
			Name: "node-triage", Version: "1.0.0",
			ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Content:       "# Triage\n\nReview node node-1.\n",
		},
	}
	nodes := newFakeNodeService(t)
	server := newSurfaceServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListSkills:  {},
		mcp.ActionInvokeSkill: {},
		mcp.ActionListNodes:   {},
	}}, app.Services{Nodes: nodes, Skills: skills})
	actor := mcpSkillActor(domain.PermissionMCPRead, domain.PermissionSkillsRead)

	toolsResult := resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", map[string]any{})))
	toolNames := toolsOf(t, toolsResult)
	found := map[string]bool{}
	for _, entry := range toolsResult["tools"].([]any) {
		tool, _ := entry.(map[string]any)
		name, _ := tool["name"].(string)
		found[name] = true
		if name == mcp.ToolListSkills || name == mcp.ToolInvokeSkill {
			annotations, _ := tool["annotations"].(map[string]any)
			if annotations["readOnlyHint"] != true {
				t.Errorf("%s does not advertise readOnlyHint", name)
			}
			if tool["x-fleetops-risk"] != "low" {
				t.Errorf("%s risk = %v, want low", name, tool["x-fleetops-risk"])
			}
		}
	}
	if !found[mcp.ToolListSkills] || !found[mcp.ToolInvokeSkill] {
		t.Fatalf("tools/list = %v, want both Skill tools", toolNames)
	}

	listResult := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolListSkills, map[string]any{"limit": 10})))
	structured, _ := listResult["structuredContent"].(map[string]any)
	items, _ := structured["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("list result items = %v, want one Skill", items)
	}
	if skills.listCalls != 1 {
		t.Fatalf("ListSkills calls = %d, want 1", skills.listCalls)
	}

	invokeResult := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolInvokeSkill, map[string]any{
		"name": "node-triage", "parameters": map[string]any{"node_id": "node-1"},
	})))
	invocation, _ := invokeResult["structuredContent"].(map[string]any)
	if invocation["content"] != skills.invocation.Content || invocation["untrusted"] != true {
		t.Fatalf("invoke result = %+v", invocation)
	}
	if skills.invokeCalls != 1 {
		t.Fatalf("InvokeSkill calls = %d, want 1", skills.invokeCalls)
	}

	denials := &mcpTestDenials{}
	restrictedServer := newSurfaceServer(t, &mcp.PermissionAuthorizer{Denials: denials},
		app.Services{Nodes: nodes, Skills: skills})
	restricted := mcpSkillActor(domain.PermissionMCPRead, domain.PermissionNodesRead)
	restrictedTools := toolsOf(t, resultOf(t, restrictedServer.Handle(context.Background(),
		request(restricted, "tools/list", "", map[string]any{}))))
	for _, name := range restrictedTools {
		if name == mcp.ToolListSkills || name == mcp.ToolInvokeSkill {
			t.Fatalf("an actor without skills.read was advertised %s", name)
		}
	}
	reply := restrictedServer.Handle(context.Background(), callTool(restricted, mcp.ToolInvokeSkill,
		map[string]any{"name": "node-triage"}))
	if reply.Status != 400 {
		t.Fatalf("restricted invoke status = %d, want 400", reply.Status)
	}
	if len(denials.recorded()) == 0 {
		t.Fatal("a restricted Skill call did not record authz.denied")
	}
}

// TestMCPRemainsUsableWithoutSkillInstalled proves the optional Skill surface does not gate the
// rest of MCP.
func TestMCPRemainsUsableWithoutSkillInstalled(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t)
	server := newSurfaceServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {},
	}}, app.Services{Nodes: nodes})
	actor := mcpSkillActor(domain.PermissionMCPRead, domain.PermissionNodesRead, domain.PermissionSkillsRead)

	tools := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", map[string]any{}))))
	if len(tools) == 0 {
		t.Fatal("tools/list returned no tools without a Skill service")
	}
	for _, name := range tools {
		if name == mcp.ToolListSkills || name == mcp.ToolInvokeSkill {
			t.Fatalf("Skill tool %s was advertised without a Skill service", name)
		}
	}
	result := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolListNodes, map[string]any{})))
	if result["isError"] == true {
		t.Fatalf("fleetops_list_nodes failed without a Skill service: %+v", result)
	}
	resources := resultOf(t, server.Handle(context.Background(), request(actor, "resources/list", "", map[string]any{})))
	items, _ := resources["resources"].([]any)
	if len(items) != 1 {
		t.Fatalf("resources/list returned %d resources without a Skill service, want 1", len(items))
	}
}
