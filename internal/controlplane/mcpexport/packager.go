package mcpexport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/evidencepkg"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// BuildSpec is the frozen input of one package build.
//
// It is the seam with Issue #47: a durable export worker can implement Packager with the same
// spec, while the MCP service keeps owning preauthorization, progress, cancellation and delivery.
type BuildSpec struct {
	JobID      domain.ExportID
	Actor      app.Actor
	TaskID     domain.TaskID
	Scope      []domain.ResourceScope
	Categories []domain.EvidenceKind
}

// ProgressFunc reports a checkpoint. Returning an error stops the build at the next checkpoint.
type ProgressFunc func(percent int, stage string) error

// Packager builds one strict-redacted ordinary ZIP.
type Packager interface {
	Build(ctx context.Context, spec BuildSpec, progress ProgressFunc) (app.ExportArtifact, error)
}

// SnapshotPackager builds a package from the frozen #44 snapshot and the #45 redaction run.
//
// It packages only the snapshot's derived metadata document. The snapshot references originals by
// identity and digest and never carries their content, so the document is the evidence that can
// legitimately travel without copying source logs, command output or attachments into the MCP
// result. A richer #47 worker can add attachments and log fragments later; it must still call the
// same #45 and #46 gates.
type SnapshotPackager struct {
	Tasks     TaskReader
	Audit     AuditReader
	Snapshots app.EvidenceSnapshotService
	Redaction app.EvidenceRedactionService
	Clock     domain.Clock
}

var _ Packager = (*SnapshotPackager)(nil)

// Build implements Packager.
func (p *SnapshotPackager) Build(ctx context.Context, spec BuildSpec,
	progress ProgressFunc) (app.ExportArtifact, error) {
	if p == nil || p.Tasks == nil || p.Snapshots == nil || p.Redaction == nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonInternal,
			errors.New("the snapshot packager is not wired"))
	}
	if err := checkBuildContext(ctx); err != nil {
		return app.ExportArtifact{}, err
	}
	if err := reportProgress(progress, 5, "reading_task"); err != nil {
		return app.ExportArtifact{}, err
	}
	task, err := p.Tasks.GetTask(ctx, spec.TaskID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonTaskNotFound, err)
		}
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonInternal, err)
	}
	if err := checkBuildContext(ctx); err != nil {
		return app.ExportArtifact{}, err
	}
	if err := reportProgress(progress, 15, "collecting_snapshot"); err != nil {
		return app.ExportArtifact{}, err
	}
	snapshot, err := p.Snapshots.Collect(ctx, spec.Actor, app.EvidenceCollectRequest{
		TaskID:   task.ID,
		Scope:    append([]domain.ResourceScope(nil), spec.Scope...),
		CutoffAt: p.now(),
	})
	if err != nil {
		return app.ExportArtifact{}, mapPackagingError(err)
	}
	if snapshot.TaskID != task.ID {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonRedactionIncomplete,
			fmt.Errorf("the snapshot names task %q but the export covers %q", snapshot.TaskID, task.ID))
	}
	if err := snapshot.Verify(); err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	if err := snapshot.ValidateCore(); err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	if err := checkBuildContext(ctx); err != nil {
		return app.ExportArtifact{}, err
	}
	if err := reportProgress(progress, 30, "preparing_redaction"); err != nil {
		return app.ExportArtifact{}, err
	}

	document, err := snapshotDocument(snapshot, spec.Categories)
	if err != nil {
		return app.ExportArtifact{}, err
	}
	pipeline, err := redaction.New(redaction.Config{Clock: p.clock()})
	if err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonInternal, err)
	}
	collection, err := pipeline.CollectionStage(contract.RedactionProfileStrict,
		[]domain.EvidenceDocument{document})
	if err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	if err := checkBuildContext(ctx); err != nil {
		return app.ExportArtifact{}, err
	}
	if err := reportProgress(progress, 40, "redacting"); err != nil {
		return app.ExportArtifact{}, err
	}
	prepared, err := p.Redaction.PrepareRedaction(ctx, spec.Actor, app.EvidenceRedactionRequest{
		SnapshotID:     snapshot.ID,
		Format:         contract.ExportFormatStrictRedactedZip,
		Profile:        contract.RedactionProfileStrict,
		CollectionPass: collection.Pass,
		Documents:      []domain.EvidenceDocument{document},
	})
	if err != nil {
		return app.ExportArtifact{}, mapPackagingError(err)
	}
	if err := prepared.Run.Verify(); err != nil {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	if err := checkBuildContext(ctx); err != nil {
		return app.ExportArtifact{}, err
	}
	if err := reportProgress(progress, 60, "packaging"); err != nil {
		return app.ExportArtifact{}, err
	}

	core, err := p.coreEvidence(ctx, snapshot)
	if err != nil {
		return app.ExportArtifact{}, err
	}
	missing := missingEvidence(snapshot.Missing)
	pkg, err := evidencepkg.Build(evidencepkg.Request{
		ExportID:    spec.JobID,
		Format:      contract.ExportFormatStrictRedactedZip,
		GeneratedAt: p.now(),
		CutoffAt:    snapshot.CutoffAt,
		Scope:       append([]domain.ResourceScope(nil), snapshot.Scope...),
		Core:        core,
		Missing:     missing,
		Hold:        domain.LegalHold{},
		Run:         prepared.Run,
		Documents:   prepared.DerivedDocuments,
		// The ordinary ZIP never admits an unscanned attachment; any such file is excluded by
		// the #45 decision before this point. There is deliberately no passphrase.
		AllowUnscanned: false,
	})
	if err != nil {
		return app.ExportArtifact{}, mapPackagingError(err)
	}
	if pkg.Format != contract.ExportFormatStrictRedactedZip {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonFormatNotSupported,
			fmt.Errorf("the packager produced %q", pkg.Format))
	}
	if len(pkg.SHA256) != 64 || pkg.SizeBytes != int64(len(pkg.Data)) || len(pkg.Sidecar) == 0 {
		return app.ExportArtifact{}, app.NewExportFailure(app.ExportReasonIntegrity,
			errors.New("the package metadata is inconsistent"))
	}
	if err := checkBuildContext(ctx); err != nil {
		return app.ExportArtifact{}, err
	}
	if err := reportProgress(progress, 90, "sealing"); err != nil {
		return app.ExportArtifact{}, err
	}
	return app.ExportArtifact{
		ExportID:         spec.JobID,
		SHA256:           pkg.SHA256,
		SizeBytes:        pkg.SizeBytes,
		ArchiveName:      pkg.ArchiveName,
		Sidecar:          append([]byte(nil), pkg.Sidecar...),
		Data:             pkg.Data,
		RedactionProfile: contract.RedactionProfileStrict,
	}, nil
}

// now returns the packager clock instant.
func (p *SnapshotPackager) now() domain.Timestamp {
	if p != nil && p.Clock != nil {
		return p.Clock.Now().UTC()
	}
	return time.Now().UTC()
}

// clock returns the packager clock for the redaction pipeline.
func (p *SnapshotPackager) clock() domain.Clock {
	if p != nil && p.Clock != nil {
		return p.Clock
	}
	return domain.SystemClock{}
}

// snapshotDocument renders the filtered metadata document that is redacted and packaged.
//
// It includes only the snapshot's references, provenance and digests. It never includes attachment
// bytes, log lines or command output; those belong to a separate package entry when #47 wires the
// attachment store, and they still pass through #45 before they reach a ZIP.
func snapshotDocument(snapshot domain.EvidenceSnapshot, categories []domain.EvidenceKind) (domain.EvidenceDocument, error) {
	allowed := make(map[domain.EvidenceKind]struct{}, len(categories))
	for _, category := range categories {
		allowed[category] = struct{}{}
	}
	filtered := snapshot
	filtered.Items = make([]domain.EvidenceItem, 0, len(snapshot.Items))
	for _, item := range snapshot.Items {
		if len(allowed) > 0 {
			if _, include := allowed[item.Kind]; !include {
				continue
			}
		}
		filtered.Items = append(filtered.Items, item)
	}
	document := struct {
		Schema     string                  `json:"schema"`
		Categories []domain.EvidenceKind   `json:"categories"`
		Snapshot   domain.EvidenceSnapshot `json:"snapshot"`
	}{
		Schema:     "fleetops-mcp-evidence-snapshot-v1",
		Categories: append([]domain.EvidenceKind(nil), categories...),
		Snapshot:   filtered,
	}
	content, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return domain.EvidenceDocument{}, app.NewExportFailure(app.ExportReasonInternal, err)
	}
	return domain.EvidenceDocument{
		Name:    "metadata/snapshot.json",
		Content: content,
		Metadata: domain.AttachmentMetadata{
			Name:      "snapshot.json",
			SizeBytes: int64(len(content)),
			Encoding:  "utf-8",
		},
	}, nil
}

// coreEvidence reads the audit interval the snapshot froze and assembles the manifest core.
func (p *SnapshotPackager) coreEvidence(ctx context.Context,
	snapshot domain.EvidenceSnapshot) (domain.ManifestCoreEvidence, error) {
	core := domain.ManifestCoreEvidence{
		TaskID:          snapshot.TaskID,
		PlanID:          snapshot.PlanID,
		PlanFingerprint: snapshot.PlanFingerprint,
		Complete:        true,
	}
	for _, item := range snapshot.Items {
		if item.Approval != nil {
			core.ApprovalIDs = append(core.ApprovalIDs, item.Approval.ApprovalID)
		}
	}
	if p.Audit == nil {
		return domain.ManifestCoreEvidence{}, app.NewExportFailure(app.ExportReasonRedactionIncomplete,
			errors.New("the audit reader is not wired"))
	}
	sequences := []int64{snapshot.AuditChain.FirstSequence}
	if snapshot.AuditChain.LastSequence != snapshot.AuditChain.FirstSequence {
		sequences = append(sequences, snapshot.AuditChain.LastSequence)
	}
	seen := make(map[domain.AuditEventID]struct{}, len(sequences))
	for _, sequence := range sequences {
		if sequence < 1 {
			return domain.ManifestCoreEvidence{}, app.NewExportFailure(
				app.ExportReasonRedactionIncomplete,
				errors.New("the snapshot audit interval is invalid"))
		}
		event, err := p.Audit.GetAuditEvent(ctx, sequence)
		if err != nil {
			return domain.ManifestCoreEvidence{}, app.NewExportFailure(
				app.ExportReasonRedactionIncomplete, err)
		}
		if event.ID == "" {
			return domain.ManifestCoreEvidence{}, app.NewExportFailure(
				app.ExportReasonRedactionIncomplete,
				errors.New("the audit interval contains an event without an id"))
		}
		if _, duplicate := seen[event.ID]; duplicate {
			continue
		}
		seen[event.ID] = struct{}{}
		core.AuditEventIDs = append(core.AuditEventIDs, event.ID)
	}
	if len(core.AuditEventIDs) == 0 {
		return domain.ManifestCoreEvidence{}, app.NewExportFailure(
			app.ExportReasonRedactionIncomplete,
			errors.New("the audit interval has no retained event"))
	}
	return core, nil
}

// missingEvidence maps the snapshot's declared absences onto the manifest vocabulary.
func missingEvidence(missing []domain.EvidenceMissingEvidence) []domain.MissingEvidence {
	out := make([]domain.MissingEvidence, 0, len(missing))
	for _, entry := range missing {
		out = append(out, domain.MissingEvidence{
			Source:     string(entry.Kind) + ":" + entry.Source,
			Reason:     string(entry.Reason),
			RecordedAt: entry.RecordedAt,
			Detail:     entry.Detail,
		})
	}
	return out
}

// checkBuildContext turns cancellation into the stable export failure.
func checkBuildContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return app.NewExportFailure(app.ExportReasonCancelled, err)
	}
	return nil
}

// reportProgress invokes an optional progress callback.
func reportProgress(progress ProgressFunc, percent int, stage string) error {
	if progress == nil {
		return nil
	}
	return progress(percent, stage)
}

// mapPackagingError maps a #44/#45/#46 refusal onto a stable export reason.
func mapPackagingError(err error) error {
	if err == nil {
		return nil
	}
	var exportFailure *app.ExportFailure
	if errors.As(err, &exportFailure) {
		return err
	}
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		switch contract.ErrorCode(authErr.Code) {
		case contract.ErrorCodeNotFound:
			return app.NewExportFailure(app.ExportReasonTaskNotFound, err)
		case contract.ErrorCodePermissionDenied:
			return app.NewExportFailure(app.ExportReasonScopeNotCovered, err)
		case contract.ErrorCodeDependencyUnavailable:
			return app.NewExportFailure(app.ExportReasonScannerUnavailable, err)
		case contract.ErrorCodePayloadTooLarge:
			return app.NewExportFailure(app.ExportReasonQuotaExceeded, err)
		default:
			return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
		}
	}
	if errors.Is(err, domain.ErrScanUnavailable) {
		return app.NewExportFailure(app.ExportReasonScannerUnavailable, err)
	}
	if errors.Is(err, domain.ErrRedactionInvalid) ||
		errors.Is(err, domain.ErrRedactionIntegrity) {
		return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	}
	switch evidencepkg.RefusalReason(err) {
	case evidencepkg.ReasonNoDeliverableEntries:
		return app.NewExportFailure(app.ExportReasonNoDeliverableEntries, err)
	case evidencepkg.ReasonPackageTooLarge:
		return app.NewExportFailure(app.ExportReasonQuotaExceeded, err)
	case evidencepkg.ReasonRedactionIncomplete, evidencepkg.ReasonProfileMismatch:
		return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	case evidencepkg.ReasonAttachmentUnscanned:
		return app.NewExportFailure(app.ExportReasonRedactionIncomplete, err)
	case evidencepkg.ReasonPasswordInvalid, evidencepkg.ReasonPasswordUnexpected:
		return app.NewExportFailure(app.ExportReasonPasswordNotDelivered, err)
	}
	return app.NewExportFailure(app.ExportReasonInternal, err)
}
