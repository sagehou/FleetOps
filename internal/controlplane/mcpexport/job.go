package mcpexport

import (
	"context"
	"sync"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// jobState is one in-memory export task.
//
// Issue #47 owns durable export jobs. Until that lands, this state exists only to make the MCP
// long-task contract real: start returns before packaging, progress and status are queryable, and
// cancellation is cooperative. The seam is explicit in BuildSpec and in the package docs, so #47
// can replace the store without touching the MCP handlers or the preauthorization rules.
type jobState struct {
	mu sync.Mutex

	id       domain.ExportID
	grantID  string
	taskID   domain.TaskID
	export   *domain.Export
	actor    app.Actor
	grant    domain.ExportPreauthorization
	category []domain.EvidenceKind

	progress float64
	stage    string
	failure  app.ExportFailureReason

	artifact        *app.ExportArtifact
	artifactPath    string
	sidecarPath     string
	cancel          context.CancelFunc
	cancelRequested bool
	cancelReason    string
}

// snapshot returns a stable copy for an adapter.
func (j *jobState) snapshot(threshold int64) app.ExportJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	view := app.ExportJob{
		ID:               j.id,
		GrantID:          j.grantID,
		EvidenceTaskID:   j.taskID,
		Format:           j.export.Format,
		Scope:            append([]domain.ResourceScope(nil), j.export.Scope...),
		Categories:       append([]domain.EvidenceKind(nil), j.category...),
		ProgressPercent:  j.progress,
		Stage:            j.stage,
		FailureReason:    j.failure,
		CreatedAt:        j.export.CreatedAt,
		UpdatedAt:        exportUpdatedAt(j.export),
		ExpiresAt:        j.export.ExpiresAt,
		CreatedBy:        j.export.CreatedBy,
		CreatedByAgentID: copyAgentID(j.export.CreatedByAgentID),
		DownloadCount:    j.export.DownloadCount,
		Delivery:         string(app.ExportDeliveryHTTPS),
	}
	view.Status = j.export.Status()
	if j.artifact != nil && j.export.Status() == contract.ExportStatusReady {
		view.SHA256 = j.artifact.SHA256
		view.SizeBytes = j.artifact.SizeBytes
		view.ArchiveName = j.artifact.ArchiveName
		view.Sidecar = append([]byte(nil), j.artifact.Sidecar...)
		view.RedactionProfile = j.artifact.RedactionProfile
		if j.artifact.SizeBytes > 0 && j.artifact.SizeBytes <= threshold {
			view.Delivery = string(app.ExportDeliveryResource)
		}
	}
	view.DownloadURL = "" // filled by the service, which knows the configured origin.
	return view
}

// exportUpdatedAt returns the newest recorded lifecycle instant.
func exportUpdatedAt(export *domain.Export) domain.Timestamp {
	updated := export.CreatedAt
	if export.StartedAt != nil {
		updated = *export.StartedAt
	}
	if export.ReadyAt != nil {
		updated = *export.ReadyAt
	}
	if export.FinishedAt != nil {
		updated = *export.FinishedAt
	}
	return updated
}

// setProgress records a checkpoint.
func (j *jobState) setProgress(percent float64, stage string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	if percent >= j.progress {
		j.progress = percent
	}
	if stage != "" {
		j.stage = stage
	}
}

// isCancelRequested reports whether a cancellation was accepted.
func (j *jobState) isCancelRequested() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cancelRequested
}

// cancellationReason returns the recorded cancellation reason.
func (j *jobState) cancellationReason() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.cancelReason
}

// setCancel stores the context cancel function.
func (j *jobState) setCancel(cancel context.CancelFunc) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cancel = cancel
	if j.cancelRequested {
		cancel()
	}
}

// fail records a terminal failure reason.
func (j *jobState) fail(reason app.ExportFailureReason) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.failure = reason
}

// setArtifact records the verified package metadata.
func (j *jobState) setArtifact(artifact app.ExportArtifact, path, sidecarPath string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	copied := artifact
	copied.Data = nil
	j.artifact = &copied
	j.artifactPath = path
	j.sidecarPath = sidecarPath
}

// artifactSnapshot returns a copy of the artifact metadata.
func (j *jobState) artifactSnapshot() (app.ExportArtifact, string, string, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.artifact == nil {
		return app.ExportArtifact{}, "", "", false
	}
	artifact := *j.artifact
	artifact.Data = nil
	return artifact, j.artifactPath, j.sidecarPath, true
}

// copyAgentID copies an optional Agent identity.
func copyAgentID(value *domain.AgentIdentityID) *domain.AgentIdentityID {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
