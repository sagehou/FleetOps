package httpapi

import (
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// handleListTaskReconciliations returns one task's append-only reconciliation history.
func (s *Server) handleListTaskReconciliations(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	records, err := s.cfg.Tasks.ListReconciliations(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("taskId"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.ReconciliationList{Items: make([]generated.ReconciliationRecord, 0, len(records))}
	for _, record := range records {
		item := generated.ReconciliationRecord{
			ID: record.ID, TaskID: generated.TaskID(record.TaskID), Sequence: record.Sequence,
			Kind: record.Kind, Decision: generated.ReconciliationDecision(record.Decision),
			FromStatus: generated.TaskStatus(record.FromStatus), ToStatus: generated.TaskStatus(record.ToStatus),
			Attempt: int64(record.Attempt), EvidenceSnapshotID: record.EvidenceSnapshotID, Reason: record.Reason,
			ActorKind: generated.PrincipalKind(record.ActorKind), ActorID: record.ActorID,
			Correction: record.Correction, CreatedAt: record.CreatedAt,
		}
		if record.ActorRole != "" {
			role := string(record.ActorRole)
			item.ActorRole = &role
		}
		if record.StepUpMethod != nil {
			method := generated.StepUpMethod(*record.StepUpMethod)
			item.StepUpMethod = &method
		}
		if record.StepUpAt != nil {
			item.StepUpAt = record.StepUpAt
		}
		if record.Supersedes != "" {
			supersedes := record.Supersedes
			item.Supersedes = &supersedes
		}
		response.Items = append(response.Items, item)
	}
	writeJSON(w, http.StatusOK, response)
}

// handleReconcileTask records one manual evidence-backed decision for an Unknown task.
func (s *Server) handleReconcileTask(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := requireIdempotencyHeader(r); err != nil {
		problem(w, r, err)
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.ReconciliationRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	session := actx.Session
	if session.ID == "" || actx.User.ID == "" || session.UserID != actx.User.ID ||
		session.RevokedAt != nil || session.MFAAt.IsZero() ||
		(session.MFAMethod != domain.MFAMethodTOTP && session.MFAMethod != domain.MFAMethodRecoveryCode) ||
		string(request.StepUpMethod) != string(session.MFAMethod) {
		problem(w, r, app.NewAuthError(app.AuthCodeStepUpRequired,
			"reconciliation requires a matching verified session factor"))
		return
	}
	actor := actx.Actor(domain.TransportREST)
	actor.StepUpMethod = domain.StepUpMethod(session.MFAMethod)
	actor.StepUpAt = session.MFAAt
	result, err := s.cfg.Tasks.ReconcileUnknownIdempotent(r.Context(), actor,
		r.PathValue("taskId"), app.ReconciliationResolution{
			Outcome:        domain.TaskOutcome(request.Outcome),
			Evidence:       strings.TrimSpace(request.EvidenceSnapshotID),
			Note:           strings.TrimSpace(request.Note),
			IdempotencyKey: r.Header.Get(idempotencyKeyHeader),
		})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, apiTask(result.Value))
}
