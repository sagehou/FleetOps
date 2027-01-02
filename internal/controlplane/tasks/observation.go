package tasks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Read-only Unknown observation service (Issue #162 W04b).
//
// Observation requests are separate from task claims and never grant a write. A request binds
// exactly one task attempt, plan fingerprint, node, owning Agent and target resource set, and
// can only select a registered structured validator. The Control Plane stores a terminal result
// once and still keeps the task Unknown until a human decision.

func (s *Service) activeObservationAgent(ctx context.Context, actor app.Actor,
	agentID domain.AgentIdentityID) (domain.AgentIdentity, error) {
	if actor.Principal.Kind != contract.PrincipalKindAgent || !actor.GrantsResolved ||
		agentID == "" || actor.Principal.ID != agentID {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"a resolved Agent may only observe for itself")
	}
	identity, err := s.store.Agents().GetAgentIdentity(ctx, agentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied,
				"the Agent identity is not active")
		}
		return domain.AgentIdentity{}, mapStoreError(err)
	}
	if !identity.IsActive() {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent identity is not active")
	}
	if !actor.HasInstanceScope() && !actor.NodeScope().AllowsNode(identity.NodeID, nil) {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent is outside the caller's resource scope")
	}
	return identity, nil
}

// ClaimUnknownObservations claims bounded pending requests for the authenticated Agent.
func (s *Service) ClaimUnknownObservations(ctx context.Context, actor app.Actor,
	agentID domain.AgentIdentityID) ([]domain.UnknownObservation, error) {
	identity, err := s.activeObservationAgent(ctx, actor, agentID)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	if err := s.store.Tasks().ExpireUnknownObservations(ctx, now); err != nil {
		return nil, mapStoreError(err)
	}
	claimed, err := s.store.Tasks().ClaimUnknownObservations(ctx, identity.ID, identity.NodeID, now, 4)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return claimed, nil
}

// ReportUnknownObservation validates and stores one terminal read-only result.
func (s *Service) ReportUnknownObservation(ctx context.Context, actor app.Actor,
	observationID string, result app.ObservationResult) (app.ObservationAck, error) {
	if _, err := s.activeObservationAgent(ctx, actor, result.AgentID); err != nil {
		return app.ObservationAck{}, err
	}
	observationID = strings.TrimSpace(observationID)
	if observationID == "" || result.RequestID != observationID {
		return app.ObservationAck{}, validationError("request_id", "the request id must match the observation path")
	}
	if result.TaskID == "" || result.Attempt < 1 || result.PlanFingerprint == "" ||
		result.NodeID == "" || result.AgentID == "" || result.ObservedAt.IsZero() {
		return app.ObservationAck{}, validationError("observation", "the observation binding is incomplete")
	}
	if err := validateObservationResultShape(result); err != nil {
		return app.ObservationAck{}, err
	}
	digest, err := observationResultDigest(result)
	if err != nil {
		return app.ObservationAck{}, err
	}
	now := s.Now()
	ack := app.ObservationAck{ServerTime: now}
	var refusal error
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		observation, err := repos.Tasks().GetUnknownObservation(ctx, observationID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeNotFound, "the observation request was not found")
			}
			return err
		}
		if observation.AgentID != actor.Principal.ID || observation.AgentID != result.AgentID {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the observation belongs to another Agent")
		}
		identity, err := repos.Agents().GetAgentIdentity(ctx, observation.AgentID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the Agent identity is not active")
			}
			return err
		}
		if !identity.IsActive() || identity.NodeID != observation.NodeID || result.NodeID != observation.NodeID {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the observation node or Agent identity is not active")
		}
		if result.TaskID != observation.TaskID || result.Attempt != observation.Attempt ||
			result.PlanFingerprint != observation.PlanFingerprint ||
			result.NodeID != observation.NodeID || result.AgentID != observation.AgentID {
			return validationError("observation", "the result binding does not match the observation request")
		}
		switch observation.Status {
		case domain.ObservationStatusCompleted, domain.ObservationStatusFailed:
			if observation.ResultDigest == digest && observation.ResultStatus == result.Status {
				ack.Accepted = true
				ack.Duplicate = true
				ack.Status = observation.Status
				return nil
			}
			return app.NewAuthError(app.AuthCodeConflict,
				"a different result was already stored for this observation")
		case domain.ObservationStatusExpired:
			refusal = app.NewAuthError(app.AuthCodeStateTransitionRejected,
				"the observation request expired before the result arrived")
			return nil
		case domain.ObservationStatusPending:
			refusal = app.NewAuthError(app.AuthCodeStateTransitionRejected,
				"the observation request was not claimed")
			return nil
		case domain.ObservationStatusDispatched:
		default:
			refusal = app.NewAuthError(app.AuthCodeStateTransitionRejected, "the observation request is not reportable")
			return nil
		}
		if !now.Before(observation.ValidUntil) {
			if err := repos.Tasks().ExpireUnknownObservations(ctx, now); err != nil {
				return err
			}
			refusal = app.NewAuthError(app.AuthCodeStateTransitionRejected,
				"the observation request expired before the result arrived")
			return nil
		}
		if err := validateObservationFindingsForRequest(observation, result); err != nil {
			return err
		}
		completed := now
		observation.Status = domain.ObservationStatusCompleted
		if result.Status == domain.ObservationResultFailed {
			observation.Status = domain.ObservationStatusFailed
		}
		observation.ResultStatus = result.Status
		observation.Findings = result.Findings
		observedAt := result.ObservedAt
		observation.ObservedAt = &observedAt
		observation.ErrorCode = result.ErrorCode
		observation.ResultDigest = digest
		observation.CompletedAt = &completed
		observation.UpdatedAt = now
		if err := repos.Tasks().CompleteUnknownObservation(ctx, observation); err != nil {
			if errors.Is(err, persistence.ErrConflict) {
				return app.NewAuthError(app.AuthCodeConflict,
					"the observation request changed while the result was being stored")
			}
			return err
		}
		task, err := repos.Tasks().GetTask(ctx, observation.TaskID)
		if err != nil {
			return err
		}
		if err := s.recordAuditOutcome(ctx, repos, actor, domain.AuditActionTaskUnknownChecked,
			contract.AuditOutcomeUnknown, task, map[string]any{
				"observation_id":     observation.ID,
				"observation_remote": true,
				"observation_state":  observation.Status,
				"validator":          observation.Validator,
				"result_status":      observation.ResultStatus,
				"finding_count":      len(observation.Findings),
				"attempt":            observation.Attempt,
			}); err != nil {
			return err
		}
		ack.Accepted = true
		ack.Duplicate = false
		ack.Status = observation.Status
		return nil
	})
	if err != nil {
		return app.ObservationAck{}, mapStoreError(err)
	}
	if refusal != nil {
		return app.ObservationAck{}, refusal
	}
	return ack, nil
}

func validateObservationResultShape(result app.ObservationResult) error {
	switch result.Status {
	case domain.ObservationResultObserved:
		if len(result.Findings) == 0 || len(result.Findings) > domain.MaxObservationFindings {
			return validationError("findings", "an observed result needs between 1 and 10 findings")
		}
		if len(result.ErrorCode) > 64 {
			return validationError("error_code", "the error code is too long")
		}
		if result.ErrorCode != "" && !validObservationCode(result.ErrorCode) {
			return validationError("error_code", "the error code has an invalid format")
		}
	case domain.ObservationResultUnavailable, domain.ObservationResultFailed:
		if len(result.Findings) != 0 {
			return validationError("findings", "a failed or unavailable result must not carry findings")
		}
		if !validObservationCode(result.ErrorCode) || len(result.ErrorCode) > 64 {
			return validationError("error_code", "a stable error code is required")
		}
	default:
		return validationError("status", "status must be observed, unavailable or failed")
	}
	for _, finding := range result.Findings {
		if finding.TargetResourceID == "" || finding.Kind == "" || finding.ObservedAt.IsZero() {
			return validationError("findings", "every finding needs target_resource_id, kind and observed_at")
		}
		if !validObservationCode(finding.Kind) || len(finding.Kind) > 64 {
			return validationError("findings", "a finding kind has an invalid format")
		}
		if finding.ObservedAt.After(result.ObservedAt) {
			return validationError("observed_at", "a finding cannot be observed after the result was assembled")
		}
		if len(finding.State) > domain.MaxObservationStateFields {
			return validationError("state", "a finding carries too many state fields")
		}
		for key, value := range finding.State {
			if key == "" || len(key) > 64 || !validObservationCode(key) || len(value) > 256 {
				return validationError("state", "a finding state field is out of bounds")
			}
		}
	}
	return nil
}

func validateObservationFindingsForRequest(observation domain.UnknownObservation, result app.ObservationResult) error {
	if result.Status != domain.ObservationResultObserved {
		return nil
	}
	targets := make(map[domain.ResourceID]struct{}, len(observation.TargetResourceIDs))
	for _, id := range observation.TargetResourceIDs {
		targets[id] = struct{}{}
	}
	seen := make(map[domain.ResourceID]struct{}, len(result.Findings))
	wantKind := "systemd_unit"
	if observation.Validator == domain.ObservationValidatorDockerContainer {
		wantKind = "docker_container"
	}
	for _, finding := range result.Findings {
		if _, ok := targets[finding.TargetResourceID]; !ok {
			return validationError("findings", "a finding names a resource outside the observation targets")
		}
		if _, duplicate := seen[finding.TargetResourceID]; duplicate {
			return validationError("findings", "a target resource appears twice")
		}
		if finding.Kind != wantKind {
			return validationError("findings", "a finding kind does not match the registered validator")
		}
		seen[finding.TargetResourceID] = struct{}{}
	}
	if len(seen) != len(targets) {
		return validationError("findings", "every requested target needs exactly one finding")
	}
	return nil
}

func validObservationCode(value string) bool {
	if value == "" || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		ch := value[index]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
		case ch == '_' || ch == '.' || ch == '-':
		default:
			return false
		}
	}
	return true
}

func observationResultDigest(result app.ObservationResult) (string, error) {
	findings := append([]domain.ObservationFinding(nil), result.Findings...)
	sort.Slice(findings, func(left, right int) bool {
		return findings[left].TargetResourceID < findings[right].TargetResourceID
	})
	type digestFinding struct {
		TargetResourceID domain.ResourceID `json:"target_resource_id"`
		Kind             string            `json:"kind"`
		Found            bool              `json:"found"`
		State            map[string]string `json:"state"`
		ObservedAt       string            `json:"observed_at"`
	}
	digestFindings := make([]digestFinding, 0, len(findings))
	for _, finding := range findings {
		digestFindings = append(digestFindings, digestFinding{
			TargetResourceID: finding.TargetResourceID, Kind: finding.Kind, Found: finding.Found,
			State: finding.State, ObservedAt: finding.ObservedAt.UTC().Format(time.RFC3339Nano),
		})
	}
	payload, err := json.Marshal(struct {
		Status     string          `json:"status"`
		ErrorCode  string          `json:"error_code"`
		ObservedAt string          `json:"observed_at"`
		Findings   []digestFinding `json:"findings"`
	}{Status: result.Status, ErrorCode: result.ErrorCode,
		ObservedAt: result.ObservedAt.UTC().Format(time.RFC3339Nano), Findings: digestFindings})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func observationRequestSpec(task domain.Task) (string, domain.NodeID, []domain.ResourceID, bool) {
	validator := ""
	switch {
	case strings.HasPrefix(task.Type, "systemd."):
		validator = domain.ObservationValidatorSystemdUnit
	case strings.HasPrefix(task.Type, "docker."), strings.HasPrefix(task.Type, "compose."):
		validator = domain.ObservationValidatorDockerContainer
	default:
		return "", "", nil, false
	}
	if _, ok := domain.ControlledOperationFor(task.Type); !ok {
		return "", "", nil, false
	}
	var nodeID domain.NodeID
	resources := make([]domain.ResourceID, 0, len(task.Targets))
	seen := make(map[domain.ResourceID]struct{}, len(task.Targets))
	for _, target := range task.Targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			if nodeID != "" && nodeID != target.ID {
				return "", "", nil, false
			}
			nodeID = target.ID
		case contract.ScopeTypeResource:
			if _, duplicate := seen[target.ID]; duplicate {
				continue
			}
			seen[target.ID] = struct{}{}
			resources = append(resources, target.ID)
		default:
			return "", "", nil, false
		}
	}
	if nodeID == "" || len(resources) == 0 || len(resources) > domain.MaxObservationTargets {
		return "", "", nil, false
	}
	sort.Slice(resources, func(left, right int) bool { return resources[left] < resources[right] })
	return validator, nodeID, resources, true
}

func (s *Service) scheduleObservationTx(ctx context.Context, repos persistence.Repositories,
	current domain.Task, attempt int, now domain.Timestamp) (*domain.UnknownObservation, error) {
	if attempt < 1 {
		return nil, nil
	}
	latest, err := repos.Tasks().LatestAttempt(ctx, current.ID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if latest.Attempt != attempt || latest.AgentID == "" {
		return nil, nil
	}
	validator, nodeID, targets, ok := observationRequestSpec(current)
	if !ok {
		return nil, nil
	}
	identity, err := repos.Agents().GetAgentIdentity(ctx, latest.AgentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if !identity.IsActive() || identity.NodeID != nodeID {
		return nil, nil
	}
	existing, err := repos.Tasks().ListUnknownObservations(ctx, current.ID)
	if err != nil {
		return nil, err
	}
	if len(existing) >= domain.MaxRemoteUnknownObservations {
		return nil, nil
	}
	for _, observation := range existing {
		if observation.Status == domain.ObservationStatusPending || observation.Status == domain.ObservationStatusDispatched {
			return nil, nil
		}
	}
	if len(existing) > 0 {
		last := existing[len(existing)-1]
		if last.CompletedAt != nil && now.Before(last.CompletedAt.Add(domain.ObservationRetryBackoff)) {
			return nil, nil
		}
	}
	observationID, err := s.newID()
	if err != nil {
		return nil, fmt.Errorf("generate observation id: %w", err)
	}
	observation := domain.UnknownObservation{
		ID:                observationID,
		TaskID:            current.ID,
		Attempt:           attempt,
		NodeID:            nodeID,
		AgentID:           identity.ID,
		PlanFingerprint:   current.PlanFingerprint,
		Operation:         current.Type,
		Validator:         validator,
		TargetResourceIDs: targets,
		Status:            domain.ObservationStatusPending,
		RequestedAt:       now,
		ValidUntil:        now.Add(domain.ObservationValidityWindow),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := repos.Tasks().CreateUnknownObservation(ctx, observation); err != nil {
		return nil, err
	}
	return &observation, nil
}
