package authsvc

import (
	"context"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// RecordDenial appends a redacted audit event for an authorization refusal.
//
// The detail carries only the stable reason and the requested resource scope. A request body,
// credential, header or free-form message is never included, so the audit record cannot become a
// secondary leak. The event is written in its own transaction because a refusal has no state
// change to commit with it.
func (s *Service) RecordDenial(ctx context.Context, actor app.Actor, target []domain.ResourceScope, reason string) error {
	if reason == "" {
		reason = "denied"
	}
	now := s.now()
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportREST
	}
	auditActor := domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := domain.AgentIdentityID(actor.Principal.ID)
		auditActor.AgentID = &agentID
	}
	event := domain.AuditEvent{
		ID:          newID(),
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      domain.AuditActionAuthorizationDenied,
		Outcome:     domain.AuditOutcomeDenied,
		Actor:       auditActor,
		Target:      append([]domain.ResourceScope(nil), target...),
		RequestID:   actor.RequestID,
		Transport:   transport,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: map[string]any{"reason": reason},
	}
	_, err := s.store.Auth().AppendAuditEvent(ctx, event)
	return mapStoreError(err)
}

// compile-time assertion that the authentication service is a denial recorder.
var _ app.DenialRecorder = (*Service)(nil)
