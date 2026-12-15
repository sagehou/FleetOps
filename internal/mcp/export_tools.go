package mcp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// MCP evidence-export tools (Issue #48).
//
// The tools are adapters over app.EvidenceExportService. They never package synchronously: start
// returns an Export ID, get reports progress, cancel requests a checkpoint stop, and download
// returns a bounded MCP resource reference. A package above the MCP resource limit is refused
// with quota_exceeded rather than publishing a URL that no handler serves. The ZIP is read
// through `fleetops://exports/{exportId}/package`, so a multi-megabyte archive never becomes a
// model-visible tool payload.
//
// The catalogue is filtered by the same Authorizer as every other tool. Preauthorization
// management is additionally hidden from Agents and non-Owner/Admin humans; the service enforces
// the same rule again, so hiding is not authorization.

// maxMCPAttachmentBase64Length bounds the encoded value the schema accepts. The decoded bytes
// are still validated by #45's 50 MiB per-file limit; the MCP request body limit is separate.
const maxMCPAttachmentBase64Length = ((50 << 20) + 2) / 3 * 4

// Tool names of the MCP evidence-export surface.
const (
	// ToolCreateExportPreauthorization issues one Owner/Admin grant.
	ToolCreateExportPreauthorization = "fleetops_create_export_preauthorization"
	// ToolListExportPreauthorizations lists the grants the caller may administer.
	ToolListExportPreauthorizations = "fleetops_list_export_preauthorizations"
	// ToolRevokeExportPreauthorization withdraws a grant immediately.
	ToolRevokeExportPreauthorization = "fleetops_revoke_export_preauthorization"
	// ToolStartEvidenceExport admits one asynchronous export.
	ToolStartEvidenceExport = "fleetops_start_evidence_export"
	// ToolGetEvidenceExport reads progress or the terminal result.
	ToolGetEvidenceExport = "fleetops_get_evidence_export"
	// ToolCancelEvidenceExport requests a cooperative stop.
	ToolCancelEvidenceExport = "fleetops_cancel_evidence_export"
	// ToolDownloadEvidenceExport re-authorizes and returns the delivery reference.
	ToolDownloadEvidenceExport = "fleetops_download_evidence_export"
)

// exportCatalogue returns the Issue #48 tool descriptors.
func exportCatalogue() []toolDescriptor {
	return []toolDescriptor{
		{
			Name:   ToolCreateExportPreauthorization,
			Action: ActionCreateExportPreauthorization,
			Title:  "Create an export preauthorization",
			Description: "Grant one Agent the right to export evidence over a frozen resource scope, " +
				"of a whitelisted category set, until an expiry. Owner/Admin only. The format is " +
				"always the strict-redacted ordinary ZIP; MCP never delivers the AES-256 package or " +
				"its one-time passphrase.",
			InputSchema: createExportPreauthorizationSchema(),
			Annotations: writeAnnotations("Create an export preauthorization", false, false),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelLow,
				DryRunSupported: false,
				Retryable:       false,
				ImpactScope:     "fleet",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolListExportPreauthorizations,
			Action: ActionListExportPreauthorizations,
			Title:  "List export preauthorizations",
			Description: "List the evidence-export grants the caller may administer. Owner sees " +
				"every grant; Admin sees only grants inside their own administration scope.",
			InputSchema: listExportPreauthorizationsSchema(),
			Annotations: readOnlyAnnotations("List export preauthorizations"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolRevokeExportPreauthorization,
			Action: ActionRevokeExportPreauthorization,
			Title:  "Revoke an export preauthorization",
			Description: "Withdraw an export grant immediately. New exports and new downloads are " +
				"refused; a package already produced keeps its own retention window and is not " +
				"deleted by revocation.",
			InputSchema: revokeExportPreauthorizationSchema(),
			Annotations: writeAnnotations("Revoke an export preauthorization", true, true),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelMedium,
				Destructive:     true,
				DryRunSupported: false,
				Retryable:       true,
				ImpactScope:     "fleet",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolStartEvidenceExport,
			Action: ActionStartEvidenceExport,
			Title:  "Start an evidence export",
			Description: "Admit one asynchronous export of a task's evidence. The call returns " +
				"after the export is queued; it never packages in the request. A caller needs an " +
				"active preauthorization covering the task's resources and every requested category. " +
				"Only strict_redacted_zip is accepted.",
			InputSchema: startEvidenceExportSchema(),
			Annotations: writeAnnotations("Start an evidence export", false, true),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelLow,
				DryRunSupported: false,
				Retryable:       true,
				ImpactScope:     "fleet",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolGetEvidenceExport,
			Action: ActionReadEvidenceExport,
			Title:  "Get an evidence export",
			Description: "Read one export's progress, terminal status, complete-file SHA-256 and " +
				"delivery reference. Progress is polling-authoritative.",
			InputSchema: exportIDSchema(),
			Annotations: readOnlyAnnotations("Get an evidence export"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolCancelEvidenceExport,
			Action: ActionCancelEvidenceExport,
			Title:  "Cancel an evidence export",
			Description: "Request a cooperative stop at the next safe checkpoint. A ready package " +
				"is not cancellable; let it expire and be cleaned up instead.",
			InputSchema: cancelEvidenceExportSchema(),
			Annotations: writeAnnotations("Cancel an evidence export", true, true),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelLow,
				Destructive:     true,
				DryRunSupported: false,
				Retryable:       true,
				ImpactScope:     "fleet",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolDownloadEvidenceExport,
			Action: ActionDownloadEvidenceExport,
			Title:  "Open an evidence export package",
			Description: "Re-authorize a completed export and return its delivery reference. The " +
				"strict-redacted ZIP is read through fleetops://exports/{exportId}/package when it " +
				"is within the configured MCP resource limit; a larger package is refused as " +
				"quota_exceeded. The complete-file SHA-256 and sidecar are always returned; per-file " +
				"hashes are never produced.",
			InputSchema: exportIDSchema(),
			Annotations: readOnlyAnnotations("Open an evidence export package"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
	}
}

// createExportPreauthorizationSchema declares the Owner/Admin grant request.
func createExportPreauthorizationSchema() map[string]any {
	scopeTypes := make([]string, 0, len(contract.ScopeTypeValues))
	for _, value := range contract.ScopeTypeValues {
		scopeTypes = append(scopeTypes, string(value))
	}
	categories := make([]string, 0, len(domain.EvidenceKindValues))
	for _, value := range domain.EvidenceKindValues {
		categories = append(categories, string(value))
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"agent_id"},
		"properties": map[string]any{
			"agent_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   128,
				"description": "Agent identity receiving the grant.",
			},
			"scope": map[string]any{
				"type":        "array",
				"maxItems":    50,
				"description": "Frozen narrowing inside the Agent's current effective scope. Omit to inherit that scope.",
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"type"},
					"properties": map[string]any{
						"type": map[string]any{
							"type": "string",
							"enum": scopeTypes,
						},
						"id": map[string]any{
							"type":      "string",
							"maxLength": 128,
						},
					},
				},
			},
			"categories": map[string]any{
				"type":        "array",
				"maxItems":    len(domain.EvidenceKindValues),
				"description": "Evidence whitelist. The fixed core kinds are always included.",
				"items": map[string]any{
					"type": "string",
					"enum": categories,
				},
			},
			"expires_at": map[string]any{
				"type":        "string",
				"format":      "date-time",
				"description": "Custom expiry. Mutually exclusive with validity_days.",
			},
			"validity_days": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     3650,
				"description": "Grant lifetime in days. Prefer 30, 90, 180 or 365; a custom value is allowed.",
			},
			// Q294 policy confirmation; ordinary unscanned binaries remain excluded.
			"allow_unscanned": map[string]any{"type": "boolean", "description": "Explicit Q294 policy confirmation: permit a passphrase-protected archive to travel unchanged and marked Unscanned. Ordinary unscanned binary attachments remain excluded."},
			"note": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
		},
	}
}

// listExportPreauthorizationsSchema declares the administration list.
func listExportPreauthorizationsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"agent_id": map[string]any{
				"type":      "string",
				"maxLength": 128,
			},
			"status": map[string]any{
				"type": "string",
				"enum": []string{
					string(domain.ExportPreauthorizationActive),
					string(domain.ExportPreauthorizationRevoked),
					string(domain.ExportPreauthorizationExpired),
				},
			},
			"limit": map[string]any{
				"type":    "integer",
				"minimum": 1,
				"default": defaultPageLimit,
			},
			"cursor": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
		},
	}
}

// revokeExportPreauthorizationSchema declares the revocation.
func revokeExportPreauthorizationSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"preauthorization_id", "reason"},
		"properties": map[string]any{
			"preauthorization_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"reason": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 512,
			},
		},
	}
}

// startEvidenceExportSchema declares the asynchronous export request.
func startEvidenceExportSchema() map[string]any {
	categories := make([]string, 0, len(domain.EvidenceKindValues))
	for _, value := range domain.EvidenceKindValues {
		categories = append(categories, string(value))
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"task_id"},
		"properties": map[string]any{
			"task_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"categories": map[string]any{
				"type":        "array",
				"maxItems":    len(domain.EvidenceKindValues),
				"description": "Narrowing inside the grant whitelist. The fixed core kinds are always included.",
				"items": map[string]any{
					"type": "string",
					"enum": categories,
				},
			},
			// Inline attachment bytes are re-validated and scanned by #45 before packaging.
			"attachments": map[string]any{"type": "array", "maxItems": 200, "description": "Optional inline attachment bytes. Every item is re-validated and scanned by #45; ordinary unscanned binaries are excluded, while a confirmed encrypted archive follows Q294.", "items": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"path", "declared_type", "content_base64"}, "properties": map[string]any{"path": map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "description": "Package-relative attachment path, never a host path."}, "declared_type": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "description": "Declared type from the attachment allowlist; #45 verifies the bytes and extension."}, "content_base64": map[string]any{"type": "string", "minLength": 1, "maxLength": maxMCPAttachmentBase64Length, "description": "Base64-encoded attachment bytes, bounded by the per-file attachment limit."}}}},
			"format": map[string]any{
				"type": "string",
				"enum": []string{
					string(contract.ExportFormatStrictRedactedZip),
					string(contract.ExportFormatAES256Zip),
				},
				"default":     string(contract.ExportFormatStrictRedactedZip),
				"description": "AES-256 is refused with format_not_supported: MCP never carries its passphrase.",
			},
			"idempotency_key": idempotencyKeySchema(),
		},
	}
}

// exportIDSchema declares the single-export lookup.
func exportIDSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"export_id"},
		"properties": map[string]any{
			"export_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
		},
	}
}

// cancelEvidenceExportSchema declares the cooperative cancellation.
func cancelEvidenceExportSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"export_id"},
		"properties": map[string]any{
			"export_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"reason": map[string]any{
				"type":      "string",
				"maxLength": 128,
			},
		},
	}
}

// exportPreauthorizationView is one grant projection.
type exportPreauthorizationView struct {
	ID           string            `json:"id"`
	AgentID      string            `json:"agent_id"`
	Scope        []exportScopeView `json:"scope"`
	Categories   []string          `json:"categories"`
	Format       string            `json:"format"`
	Status       string            `json:"status"`
	Note         string            `json:"note,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	ExpiresAt    time.Time         `json:"expires_at"`
	RevokedAt    *time.Time        `json:"revoked_at,omitempty"`
	RevokedBy    *principalView    `json:"revoked_by,omitempty"`
	RevokeReason string            `json:"revoke_reason,omitempty"`

	AllowUnscanned bool `json:"allow_unscanned"`
}

// exportScopeView is one scope entry.
type exportScopeView struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// exportPreauthorizationListView is one page of grants.
type exportPreauthorizationListView struct {
	Items []exportPreauthorizationView `json:"items"`
	Page  PageView                     `json:"page"`
}

// exportJobView is one export's progress or result.
type exportJobView struct {
	ExportID         domain.ExportID   `json:"export_id"`
	TaskID           domain.TaskID     `json:"task_id"`
	Status           string            `json:"status"`
	Format           string            `json:"format"`
	Scope            []exportScopeView `json:"scope"`
	Categories       []string          `json:"categories"`
	ProgressPercent  float64           `json:"progress_percent"`
	Stage            string            `json:"stage,omitempty"`
	FailureReason    string            `json:"failure_reason,omitempty"`
	SHA256           string            `json:"sha256,omitempty"`
	SizeBytes        int64             `json:"size_bytes,omitempty"`
	ArchiveName      string            `json:"archive_name,omitempty"`
	Sidecar          string            `json:"sidecar,omitempty"`
	RedactionProfile string            `json:"redaction_profile,omitempty"`
	Delivery         string            `json:"delivery,omitempty"`
	ResourceURI      string            `json:"resource_uri,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
}

// exportDownloadView is the delivery reference returned by the download tool.
type exportDownloadView struct {
	ExportID         domain.ExportID `json:"export_id"`
	SHA256           string          `json:"sha256"`
	SizeBytes        int64           `json:"size_bytes"`
	ArchiveName      string          `json:"archive_name"`
	Sidecar          string          `json:"sidecar"`
	Delivery         string          `json:"delivery"`
	ResourceURI      string          `json:"resource_uri,omitempty"`
	RedactionProfile string          `json:"redaction_profile"`
}

// toolCreateExportPreauthorization implements fleetops_create_export_preauthorization.
func (s *Server) toolCreateExportPreauthorization(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	agentID, err := requiredStringArgument("agent_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	scope, err := exportScopeArgument(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	categories, err := evidenceCategoryArgument(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	expiresAt, hasExpires, err := optionalInstant("expires_at", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	validity, hasValidity, err := optionalIntArgument("validity_days", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	allowUnscanned, hasAllowUnscanned, err := optionalBoolArgument("allow_unscanned", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	note, hasNote, err := optionalStringArgument("note", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	input := app.ExportPreauthorizationInput{
		AgentID:    agentID,
		Scope:      scope,
		Categories: categories,
	}
	if hasExpires {
		input.ExpiresAt = expiresAt
	}
	if hasValidity {
		input.ValidityDays = validity
	}
	if hasAllowUnscanned {
		input.AllowUnscanned = allowUnscanned
	}
	if hasNote {
		input.Note = note
	}
	grant, err := s.services.EvidenceExports.CreatePreauthorization(ctx, actor, input)
	if err != nil {
		return exportFailureResult(err), nil
	}
	return boundedResult(exportPreauthorizationViewFor(grant, nowUTC())), nil
}

// toolListExportPreauthorizations implements fleetops_list_export_preauthorizations.
func (s *Server) toolListExportPreauthorizations(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	filter := app.ExportPreauthorizationFilter{}
	agentID, hasAgent, err := optionalStringArgument("agent_id", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if hasAgent {
		filter.AgentID = agentID
	}
	statusRaw, hasStatus, err := optionalStringArgument("status", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if hasStatus {
		status := domain.ExportPreauthorizationStatus(statusRaw)
		if !domain.IsKnownExportPreauthorizationStatus(status) {
			return nil, invalidParams("status is not a declared preauthorization state")
		}
		filter.Status = &status
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	result, err := s.services.EvidenceExports.ListPreauthorizations(ctx, actor, filter,
		newPageRequest(limit, cursor))
	if err != nil {
		return exportFailureResult(err), nil
	}
	now := nowUTC()
	view := exportPreauthorizationListView{
		Items: make([]exportPreauthorizationView, 0, len(result.Items)),
		Page:  toPageView(result.Page),
	}
	for _, grant := range result.Items {
		view.Items = append(view.Items, exportPreauthorizationViewFor(grant, now))
	}
	return boundedResult(view), nil
}

// toolRevokeExportPreauthorization implements fleetops_revoke_export_preauthorization.
func (s *Server) toolRevokeExportPreauthorization(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	id, err := requiredStringArgument("preauthorization_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	reason, err := requiredStringArgument("reason", arguments, 512)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	grant, err := s.services.EvidenceExports.RevokePreauthorization(ctx, actor, id, reason)
	if err != nil {
		return exportFailureResult(err), nil
	}
	return boundedResult(exportPreauthorizationViewFor(grant, nowUTC())), nil
}

// toolStartEvidenceExport implements fleetops_start_evidence_export.
func (s *Server) toolStartEvidenceExport(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	taskID, err := requiredStringArgument("task_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	categories, err := evidenceCategoryArgument(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	attachments, err := exportAttachmentsArgument(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	format := contract.ExportFormatStrictRedactedZip
	formatRaw, hasFormat, err := optionalStringArgument("format", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if hasFormat {
		parsed, parseErr := contract.ParseExportFormat(formatRaw)
		if parseErr != nil {
			return nil, invalidParams("format is not a declared export format")
		}
		format = parsed
	}
	idempotencyKey, _, err := optionalStringArgument("idempotency_key", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if idempotencyKey != "" && (len(idempotencyKey) < 8 || len(idempotencyKey) > 128) {
		return nil, invalidParams("idempotency_key must be between 8 and 128 characters")
	}
	result, err := s.services.EvidenceExports.StartExport(ctx, actor, app.ExportStartInput{
		TaskID:         taskID,
		Categories:     categories,
		Format:         format,
		IdempotencyKey: idempotencyKey,
		Attachments:    attachments,
	})
	if err != nil {
		return exportFailureResult(err), nil
	}
	return boundedResult(exportJobViewFor(result.Value)), nil
}

// toolGetEvidenceExport implements fleetops_get_evidence_export.
func (s *Server) toolGetEvidenceExport(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	id, err := requiredStringArgument("export_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	job, err := s.services.EvidenceExports.GetExport(ctx, actor, id)
	if err != nil {
		return exportFailureResult(err), nil
	}
	return boundedResult(exportJobViewFor(job)), nil
}

// toolCancelEvidenceExport implements fleetops_cancel_evidence_export.
func (s *Server) toolCancelEvidenceExport(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	id, err := requiredStringArgument("export_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	reason, _, err := optionalStringArgument("reason", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	job, err := s.services.EvidenceExports.CancelExport(ctx, actor, id, reason)
	if err != nil {
		return exportFailureResult(err), nil
	}
	return boundedResult(exportJobViewFor(job)), nil
}

// toolDownloadEvidenceExport implements fleetops_download_evidence_export.
func (s *Server) toolDownloadEvidenceExport(ctx context.Context, actor app.Actor,
	arguments map[string]any) (any, *protocolFailure) {
	if s.services.EvidenceExports == nil {
		return dependencyUnavailableResult("MCP evidence export"), nil
	}
	id, err := requiredStringArgument("export_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	artifact, err := s.services.EvidenceExports.OpenExport(ctx, actor, id)
	if err != nil {
		return exportFailureResult(err), nil
	}
	return boundedResult(exportDownloadViewFor(artifact)), nil
}

// exportPreauthorizationViewFor projects a grant with its effective status.
func exportPreauthorizationViewFor(grant domain.ExportPreauthorization, now time.Time) exportPreauthorizationView {
	view := exportPreauthorizationView{
		ID:         grant.ID,
		AgentID:    grant.GranteeID,
		Scope:      make([]exportScopeView, 0, len(grant.Scope)),
		Categories: categoryStringsForMCP(grant.Categories),
		Format:     string(grant.Format),
		Status:     string(grant.StatusAt(now)),
		Note:       grant.Note,
		CreatedAt:  grant.CreatedAt.UTC(),
		ExpiresAt:  grant.ExpiresAt.UTC(),
	}
	view.AllowUnscanned = grant.AllowUnscanned
	for _, entry := range grant.Scope {
		view.Scope = append(view.Scope, exportScopeView{Type: string(entry.Type), ID: entry.ID})
	}
	if grant.RevokedAt != nil {
		revokedAt := grant.RevokedAt.UTC()
		view.RevokedAt = &revokedAt
	}
	if grant.RevokedBy != nil {
		view.RevokedBy = &principalView{Kind: grant.RevokedBy.Kind, ID: grant.RevokedBy.ID}
	}
	view.RevokeReason = grant.RevokeReason
	return view
}

// exportJobViewFor projects one asynchronous export.
func exportJobViewFor(job app.ExportJob) exportJobView {
	view := exportJobView{
		ExportID:         job.ID,
		TaskID:           job.EvidenceTaskID,
		Status:           string(job.Status),
		Format:           string(job.Format),
		Scope:            make([]exportScopeView, 0, len(job.Scope)),
		Categories:       categoryStringsForMCP(job.Categories),
		ProgressPercent:  job.ProgressPercent,
		Stage:            job.Stage,
		FailureReason:    string(job.FailureReason),
		SHA256:           job.SHA256,
		SizeBytes:        job.SizeBytes,
		ArchiveName:      job.ArchiveName,
		Sidecar:          string(job.Sidecar),
		RedactionProfile: string(job.RedactionProfile),
		Delivery:         job.Delivery,
		CreatedAt:        job.CreatedAt.UTC(),
		ExpiresAt:        job.ExpiresAt.UTC(),
	}
	for _, entry := range job.Scope {
		view.Scope = append(view.Scope, exportScopeView{Type: string(entry.Type), ID: entry.ID})
	}
	if job.Status == contract.ExportStatusReady && job.Delivery == string(app.ExportDeliveryResource) {
		view.ResourceURI = exportPackageURI(job.ID)
	}
	return view
}

// exportDownloadViewFor projects one delivery reference. The ZIP bytes are deliberately absent;
// the package is read through the same MCP resource every time.
func exportDownloadViewFor(artifact app.ExportArtifact) exportDownloadView {
	view := exportDownloadView{
		ExportID:         artifact.ExportID,
		SHA256:           artifact.SHA256,
		SizeBytes:        artifact.SizeBytes,
		ArchiveName:      artifact.ArchiveName,
		Sidecar:          string(artifact.Sidecar),
		Delivery:         artifact.Delivery,
		RedactionProfile: string(artifact.RedactionProfile),
	}
	view.ResourceURI = exportPackageURI(artifact.ExportID)
	return view
}

// exportAttachmentsArgument decodes the optional inline attachment array. The declared type and
// extension are validated by #45; this layer only enforces the JSON shape, the encoded bound and
// the base64 decoding so a malformed transport value is an invalid-argument error, not a job.
func exportAttachmentsArgument(arguments map[string]any) ([]app.EvidenceAttachmentInput, error) {
	raw, ok := arguments["attachments"]
	if !ok || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New("attachments must be an array")
	}
	attachments := make([]app.EvidenceAttachmentInput, 0, len(items))
	for index, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("attachment entries must be objects")
		}
		path, ok := object["path"].(string)
		if !ok || path == "" {
			return nil, errors.New("each attachment requires a non-empty path")
		}
		declaredType, ok := object["declared_type"].(string)
		if !ok || declaredType == "" {
			return nil, errors.New("each attachment requires a non-empty declared_type")
		}
		encoded, ok := object["content_base64"].(string)
		if !ok || encoded == "" {
			return nil, errors.New("each attachment requires content_base64")
		}
		if len(encoded) > maxMCPAttachmentBase64Length {
			return nil, errors.New("an attachment exceeds the encoded size bound")
		}
		content, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("attachment %d content_base64 is invalid", index+1)
		}
		if len(content) == 0 {
			return nil, fmt.Errorf("attachment %d content is empty", index+1)
		}
		if int64(len(content)) > 50<<20 {
			return nil, fmt.Errorf("attachment %d exceeds the per-file size bound", index+1)
		}
		attachments = append(attachments, app.EvidenceAttachmentInput{ID: fmt.Sprintf("mcp-att-%04d", index+1), Path: path, DeclaredType: declaredType, SizeBytes: int64(len(content)), Content: content, Kind: "regular"})
	}
	return attachments, nil
}

// exportScopeArgument reads the optional scope array.
func exportScopeArgument(arguments map[string]any) ([]domain.ResourceScope, error) {
	raw, ok := arguments["scope"]
	if !ok || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New("scope must be an array of objects")
	}
	scope := make([]domain.ResourceScope, 0, len(items))
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("scope entries must be objects")
		}
		typeRaw, ok := object["type"]
		if !ok {
			return nil, errors.New("scope entries require a type")
		}
		typeText, err := stringValue("scope.type", typeRaw)
		if err != nil {
			return nil, err
		}
		scopeType, err := contract.ParseScopeType(typeText)
		if err != nil {
			return nil, errors.New("scope.type is not a declared scope type")
		}
		id := ""
		if rawID, present := object["id"]; present {
			id, err = stringValue("scope.id", rawID)
			if err != nil {
				return nil, err
			}
		}
		entry, err := domain.NewResourceScope(scopeType, id)
		if err != nil {
			return nil, err
		}
		scope = append(scope, entry)
	}
	return scope, nil
}

// evidenceCategoryArgument reads the optional evidence-category array.
func evidenceCategoryArgument(arguments map[string]any) ([]domain.EvidenceKind, error) {
	values, err := stringListArgument("categories", arguments)
	if err != nil {
		return nil, err
	}
	categories := make([]domain.EvidenceKind, 0, len(values))
	for _, value := range values {
		kind := domain.EvidenceKind(value)
		if !domain.IsKnownEvidenceKind(kind) {
			return nil, fmt.Errorf("categories contains an undeclared evidence kind: %s", value)
		}
		categories = append(categories, kind)
	}
	return categories, nil
}

// categoryStringsForMCP renders evidence categories for a view.
func categoryStringsForMCP(categories []domain.EvidenceKind) []string {
	out := make([]string, 0, len(categories))
	for _, category := range categories {
		out = append(out, string(category))
	}
	return out
}

// exportPackageBlob encodes one package for a resource content block.
func exportPackageBlob(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// exportPackageURI is the stable resource identity of one package.
func exportPackageURI(id domain.ExportID) string {
	return resourceScheme + "://" + resourceAuthorityExports + "/" +
		url.PathEscape(id) + "/package"
}

// exportFailureResult maps a stable export failure onto a tool result.
//
// The fixed reason travels in `fleetops_reason` so a model never has to parse the detail text to
// distinguish "no preauthorization" from "the grant is narrower than the task".
func exportFailureResult(err error) toolResult {
	var exportErr *app.ExportFailure
	if errors.As(err, &exportErr) {
		code := exportErr.Code()
		problem := newProblem(code, statusForCode(code), string(exportErr.Reason))
		problem.Recovery = ptr(exportRecovery(exportErr.Reason))
		return toolResult{
			ResultType: resultTypeComplete,
			Content: []textContent{{
				Type: "text",
				Text: "export refused: " + string(exportErr.Reason),
			}},
			IsError: true,
			Problem: problem,
			Reason:  string(exportErr.Reason),
		}
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		code := contract.ErrorCode(authErr.Code)
		status := authErr.Status
		if status == 0 {
			status = statusForCode(code)
		}
		problem := newProblem(code, status, safeDetail(code))
		problem.Recovery = ptr(recoveryForCode(code))
		return toolResult{
			ResultType: resultTypeComplete,
			Content:    []textContent{{Type: "text", Text: safeDetail(code)}},
			IsError:    true,
			Problem:    problem,
		}
	}
	return failureResult(contract.ErrorCodeInternalError,
		"the export failed, and the failure was recorded against this request", "contact_owner")
}

// exportRecovery maps a reason to the documented stable recovery hint.
func exportRecovery(reason app.ExportFailureReason) string {
	switch reason {
	case app.ExportReasonPreauthorizationRequired, app.ExportReasonPreauthorizationExpired,
		app.ExportReasonPreauthorizationRevoked, app.ExportReasonScopeNotCovered,
		app.ExportReasonCategoryNotAllowed:
		return "request_preauthorization"
	case app.ExportReasonFormatNotSupported, app.ExportReasonRedactionIncomplete,
		app.ExportReasonNoDeliverableEntries:
		return "fix_request"
	case app.ExportReasonScannerUnavailable:
		return "retry_later"
	case app.ExportReasonQuotaExceeded:
		return "retry_later"
	case app.ExportReasonExportNotReady:
		return "retry_later"
	case app.ExportReasonTaskNotFound, app.ExportReasonExportNotFound:
		return "fix_request"
	default:
		return "contact_owner"
	}
}
