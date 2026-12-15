package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// MCP evidence-export tool tests (Issue #48). They run inside the package so the catalogue,
// quota classification and wire projections are asserted directly, without exporting test-only
// helpers.

// exportTestExports is a minimal app.EvidenceExportService double.
type exportTestExports struct {
	app.EvidenceExportService
	start  func(context.Context, app.Actor, app.ExportStartInput) (app.IdempotentResult[app.ExportJob], error)
	get    func(context.Context, app.Actor, domain.ExportID) (app.ExportJob, error)
	cancel func(context.Context, app.Actor, domain.ExportID, string) (app.ExportJob, error)
	open   func(context.Context, app.Actor, domain.ExportID) (app.ExportArtifact, error)
}

func (f *exportTestExports) StartExport(ctx context.Context, actor app.Actor,
	input app.ExportStartInput) (app.IdempotentResult[app.ExportJob], error) {
	return f.start(ctx, actor, input)
}
func (f *exportTestExports) GetExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (app.ExportJob, error) {
	return f.get(ctx, actor, id)
}
func (f *exportTestExports) CancelExport(ctx context.Context, actor app.Actor, id domain.ExportID,
	reason string) (app.ExportJob, error) {
	return f.cancel(ctx, actor, id, reason)
}
func (f *exportTestExports) OpenExport(ctx context.Context, actor app.Actor,
	id domain.ExportID) (app.ExportArtifact, error) {
	return f.open(ctx, actor, id)
}

// exportTestNodes embeds the interface to satisfy the mandatory node port; export tools never
// call it.
type exportTestNodes struct{ app.NodeService }

// exportTestActor is an Owner with the export and task permissions on one node.
func exportTestActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		Role:      domain.RoleOwner,
		Permissions: []domain.Permission{
			domain.PermissionMCPRead,
			domain.PermissionEvidenceExport,
			domain.PermissionTasksRead,
			domain.PermissionTasksOperate,
		},
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		Transport: domain.TransportMCP,
	}
}

// exportTestServer builds a core with the export service and the production authorizer.
func exportTestServer(t *testing.T, exports app.EvidenceExportService) *Server {
	t.Helper()
	server, err := NewServer(Config{
		Services: app.Services{
			Nodes:           exportTestNodes{},
			EvidenceExports: exports,
		},
		Authorizer: &PermissionAuthorizer{},
		Info:       ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return server
}

// exportTestJob returns a completed export view.
func exportTestJob() app.ExportJob {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	return app.ExportJob{
		ID:               "export-1",
		GrantID:          "grant-1",
		EvidenceTaskID:   "task-1",
		Status:           contract.ExportStatusReady,
		Format:           contract.ExportFormatStrictRedactedZip,
		Scope:            []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		Categories:       append([]domain.EvidenceKind(nil), domain.CoreExportEvidenceKinds...),
		ProgressPercent:  100,
		Stage:            "ready",
		SHA256:           strings.Repeat("a", 64),
		SizeBytes:        3,
		ArchiveName:      "export-1.zip",
		Sidecar:          []byte(strings.Repeat("a", 64) + "  export-1.zip\n"),
		CreatedAt:        now,
		UpdatedAt:        now.Add(time.Minute),
		ExpiresAt:        now.Add(24 * time.Hour),
		CreatedBy:        domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-owner"},
		DownloadCount:    0,
		RedactionProfile: contract.RedactionProfileStrict,
		Delivery:         string(app.ExportDeliveryResource),
		DownloadURL:      "/api/v1/evidence/exports/export-1/download",
	}
}

// TestExportToolsDeclareMutationAndWriteQuota pins the catalogue and quota classes.
func TestExportToolsDeclareMutationAndWriteQuota(t *testing.T) {
	t.Parallel()

	writeTools := map[string]bool{
		ToolCreateExportPreauthorization: true,
		ToolRevokeExportPreauthorization: true,
		ToolStartEvidenceExport:          true,
		ToolCancelEvidenceExport:         true,
	}
	readTools := map[string]bool{
		ToolListExportPreauthorizations: true,
		ToolGetEvidenceExport:           true,
		ToolDownloadEvidenceExport:      true,
	}
	for _, descriptor := range catalogue() {
		if _, declared := writeTools[descriptor.Name]; !declared {
			if _, read := readTools[descriptor.Name]; !read {
				continue
			}
			if descriptor.Mutating == nil || *descriptor.Mutating {
				t.Errorf("%s is a read tool but declares mutating=%v", descriptor.Name, descriptor.Mutating)
			}
			if got := rateClassFor(MethodToolsCall, descriptor.Name); got != RateClassRead {
				t.Errorf("%s rate class = %q, want read", descriptor.Name, got)
			}
			continue
		}
		if descriptor.Mutating == nil || !*descriptor.Mutating {
			t.Errorf("%s must declare Mutating=true", descriptor.Name)
		}
		if got := rateClassFor(MethodToolsCall, descriptor.Name); got != RateClassWrite {
			t.Errorf("%s rate class = %q, want write", descriptor.Name, got)
		}
	}
	for name := range writeTools {
		if _, ok := lookupTool(name); !ok {
			t.Errorf("write tool %s is not in the catalogue", name)
		}
	}
	for name := range readTools {
		if _, ok := lookupTool(name); !ok {
			t.Errorf("read tool %s is not in the catalogue", name)
		}
	}
}

// TestExportStartSurfacesStableFormatReason proves an AES request reaches the caller as a stable
// format_not_supported refusal, with no job created by the handler.
func TestExportStartSurfacesStableFormatReason(t *testing.T) {
	t.Parallel()

	exports := &exportTestExports{
		start: func(_ context.Context, _ app.Actor, input app.ExportStartInput) (app.IdempotentResult[app.ExportJob], error) {
			if input.Format == contract.ExportFormatAES256Zip {
				return app.IdempotentResult[app.ExportJob]{}, app.NewExportFailure(
					app.ExportReasonFormatNotSupported, errors.New("AES is never delivered through MCP"))
			}
			return app.IdempotentResult[app.ExportJob]{Value: exportTestJob()}, nil
		},
	}
	server := exportTestServer(t, exports)
	reply := server.Handle(context.Background(), exportTestToolCall(exportTestActor(),
		ToolStartEvidenceExport, map[string]any{
			"task_id": "task-1",
			"format":  string(contract.ExportFormatAES256Zip),
		}))
	if reply.Status != 200 {
		t.Fatalf("status = %d (%+v)", reply.Status, reply.Body)
	}
	result, ok := reply.Body.Result.(toolResult)
	if !ok {
		t.Fatalf("result = %T", reply.Body.Result)
	}
	if !result.IsError || result.Reason != string(app.ExportReasonFormatNotSupported) {
		t.Fatalf("result = %+v", result)
	}
	if result.Problem == nil || string(result.Problem.Code) != string(contract.ErrorCodeValidationFailed) {
		t.Fatalf("problem = %+v", result.Problem)
	}
}

// TestExportDownloadReturnsDigestSidecarAndResourceLink proves the delivery view carries the
// whole-package digest, sidecar and stable resource URI, and never a per-file hash.
func TestExportDownloadReturnsDigestSidecarAndResourceLink(t *testing.T) {
	t.Parallel()

	exports := &exportTestExports{
		open: func(context.Context, app.Actor, domain.ExportID) (app.ExportArtifact, error) {
			return app.ExportArtifact{
				ExportID:         "export-1",
				SHA256:           strings.Repeat("a", 64),
				SizeBytes:        3,
				ArchiveName:      "export-1.zip",
				Sidecar:          []byte(strings.Repeat("a", 64) + "  export-1.zip\n"),
				Data:             []byte("zip"),
				Delivery:         string(app.ExportDeliveryResource),
				RedactionProfile: contract.RedactionProfileStrict,
			}, nil
		},
	}
	server := exportTestServer(t, exports)
	reply := server.Handle(context.Background(), exportTestToolCall(exportTestActor(),
		ToolDownloadEvidenceExport, map[string]any{"export_id": "export-1"}))
	if reply.Status != 200 {
		t.Fatalf("status = %d (%+v)", reply.Status, reply.Body)
	}
	result, ok := reply.Body.Result.(structuredResult)
	if !ok {
		t.Fatalf("result = %T", reply.Body.Result)
	}
	view, ok := result.StructuredContent.(exportDownloadView)
	if !ok {
		t.Fatalf("structured content = %T", result.StructuredContent)
	}
	if view.SHA256 != strings.Repeat("a", 64) || !strings.HasPrefix(view.Sidecar, view.SHA256) {
		t.Fatalf("digest/sidecar = %q/%q", view.SHA256, view.Sidecar)
	}
	if view.ResourceURI != "fleetops://exports/export-1/package" {
		t.Fatalf("resource uri = %q", view.ResourceURI)
	}
	if view.Delivery != string(app.ExportDeliveryResource) {
		t.Fatalf("delivery = %q", view.Delivery)
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal view: %v", err)
	}
	if strings.Contains(string(encoded), "per_file") || strings.Contains(string(encoded), "file_hashes") {
		t.Fatalf("download view carries per-file hashes: %s", encoded)
	}
}

// TestExportPackageResourceSelectsBlobOrHTTPS proves the 5 MiB threshold and both delivery forms.
func TestExportPackageResourceSelectsBlobOrHTTPS(t *testing.T) {
	t.Parallel()

	small := app.ExportArtifact{
		ExportID:         "export-1",
		SHA256:           strings.Repeat("b", 64),
		SizeBytes:        3,
		ArchiveName:      "export-1.zip",
		Sidecar:          []byte("sidecar"),
		Data:             []byte("zip"),
		Delivery:         string(app.ExportDeliveryResource),
		RedactionProfile: contract.RedactionProfileStrict,
	}
	exports := &exportTestExports{
		open: func(context.Context, app.Actor, domain.ExportID) (app.ExportArtifact, error) {
			return small, nil
		},
	}
	server := exportTestServer(t, exports)
	reply := server.Handle(context.Background(), exportTestResourceCall(exportTestActor(),
		"fleetops://exports/export-1/package"))
	if reply.Status != 200 {
		t.Fatalf("small status = %d (%+v)", reply.Status, reply.Body)
	}
	smallResult, ok := reply.Body.Result.(readResourceResult)
	if !ok || len(smallResult.Contents) != 1 || smallResult.Contents[0].Blob == "" {
		t.Fatalf("small resource result = %+v", reply.Body.Result)
	}

	large := small
	large.Delivery = string(app.ExportDeliveryHTTPS)
	large.DownloadURL = "https://fleetops.example/api/v1/evidence/exports/export-1/download"
	large.SizeBytes = 6 * 1024 * 1024
	large.Data = nil
	exports.open = func(context.Context, app.Actor, domain.ExportID) (app.ExportArtifact, error) {
		return large, nil
	}
	reply = server.Handle(context.Background(), exportTestResourceCall(exportTestActor(),
		"fleetops://exports/export-1/package"))
	if reply.Status != 200 {
		t.Fatalf("large status = %d (%+v)", reply.Status, reply.Body)
	}
	largeResult, ok := reply.Body.Result.(readResourceResult)
	if !ok || len(largeResult.Contents) != 1 || largeResult.Contents[0].Text == "" {
		t.Fatalf("large resource result = %+v", reply.Body.Result)
	}
	var envelope exportResourceEnvelope
	if err := json.Unmarshal([]byte(largeResult.Contents[0].Text), &envelope); err != nil {
		t.Fatalf("decode large envelope: %v", err)
	}
	if envelope.DownloadURL != large.DownloadURL || envelope.SHA256 != large.SHA256 {
		t.Fatalf("large envelope = %+v", envelope)
	}
}

// TestExportTaskFallsBackToTheExportJob proves the Tasks extension can address an export ID while
// #47's durable export-task integration is not merged.
func TestExportTaskFallsBackToTheExportJob(t *testing.T) {
	t.Parallel()

	exports := &exportTestExports{
		get: func(context.Context, app.Actor, domain.ExportID) (app.ExportJob, error) {
			return exportTestJob(), nil
		},
	}
	server := exportTestServer(t, exports)
	reply := server.Handle(context.Background(), exportTestCall(exportTestActor(), string(MethodTasksGet), "export-1",
		map[string]any{
			"taskId": "export-1",
			"_meta": map[string]any{
				"io.modelcontextprotocol/clientCapabilities": map[string]any{
					"extensions": map[string]any{
						tasksExtensionID: map[string]any{},
					},
				},
			},
		}))
	if reply.Status != 200 {
		t.Fatalf("status = %d (%+v)", reply.Status, reply.Body)
	}
	view, ok := reply.Body.Result.(taskView)
	if !ok {
		t.Fatalf("result = %T", reply.Body.Result)
	}
	if view.TaskID != "export-1" || view.FleetOpsStatus != string(contract.TaskStatusSucceeded) {
		t.Fatalf("task view = %+v", view)
	}
	if view.Result == nil || view.Result.ExitSummary["sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("task result = %+v", view.Result)
	}
}

// TestExportCatalogueIsHiddenFromAnUnderprivilegedCaller proves a Viewer sees no export tool and
// a direct call is refused before the handler runs.
func TestExportCatalogueIsHiddenFromAnUnderprivilegedCaller(t *testing.T) {
	t.Parallel()

	exports := &exportTestExports{
		start: func(context.Context, app.Actor, app.ExportStartInput) (app.IdempotentResult[app.ExportJob], error) {
			t.Fatal("an underprivileged caller reached StartExport")
			return app.IdempotentResult[app.ExportJob]{}, nil
		},
	}
	server := exportTestServer(t, exports)
	viewer := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-viewer"},
		Role:        domain.RoleViewer,
		Permissions: []domain.Permission{domain.PermissionMCPRead, domain.PermissionNodesRead},
		Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "n1"}},
		Transport:   domain.TransportMCP,
	}
	reply := server.Handle(context.Background(), exportTestCall(viewer, string(MethodToolsList), "",
		map[string]any{}))
	if reply.Status != 200 {
		t.Fatalf("tools/list status = %d (%+v)", reply.Status, reply.Body)
	}
	list, ok := reply.Body.Result.(listToolsResult)
	if !ok {
		t.Fatalf("result = %T", reply.Body.Result)
	}
	for _, tool := range list.Tools {
		if strings.HasPrefix(tool.Name, "fleetops_") &&
			(strings.Contains(tool.Name, "export") || strings.Contains(tool.Name, "preauthorization")) {
			t.Fatalf("viewer sees export tool %q", tool.Name)
		}
	}
	reply = server.Handle(context.Background(), exportTestToolCall(viewer, ToolStartEvidenceExport,
		map[string]any{"task_id": "task-1"}))
	if reply.Status == 200 {
		t.Fatalf("viewer's export call succeeded: %+v", reply.Body.Result)
	}
}

// exportTestToolCall builds a tools/call request.
func exportTestToolCall(actor app.Actor, name string, arguments map[string]any) Call {
	return exportTestCall(actor, string(MethodToolsCall), name, map[string]any{
		"name":      name,
		"arguments": arguments,
	})
}

// exportTestResourceCall builds a resources/read request.
func exportTestResourceCall(actor app.Actor, uri string) Call {
	return exportTestCall(actor, string(MethodResourcesRead), uri, map[string]any{"uri": uri})
}

// exportTestCall builds one JSON-RPC call with matching routing headers.
func exportTestCall(actor app.Actor, method, name string, params map[string]any) Call {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		panic(err)
	}
	return Call{
		Actor:           actor,
		ProtocolVersion: string(Revision20260728),
		Method:          method,
		Name:            name,
		Body:            body,
	}
}
