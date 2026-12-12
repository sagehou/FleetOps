package domain

import (
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file adds the hydration constructors the persistence layer needs (Issue #4).
//
// Every lifecycle field in this package is unexported, so a repository that reads a row from
// storage has no way to restore the state it finds there. Reconstructing it by replaying
// ApplyTrigger would require knowing the path that produced the state and would overwrite
// UpdatedAt, FinishedAt and ReadyAt with the hydration instant - silently fabricating history.
//
// The functions below follow the same contract as the existing HydrateNode and HydrateTask:
// take the persisted values, validate every enum against the generated transition table, and
// fail on an undeclared value instead of coercing or defaulting it. A corrupted row therefore
// surfaces as an error, never as a legal-looking entity.
//
// Ownership: internal/domain belongs to Issue #3. This file is additive only; it changes no
// existing declaration. Issue #3 may fold these into its own files, and the PR that introduced
// them lists them for review.

// HydrateNodeGroup rebuilds a node group from persisted values.
//
// An archived group is a terminal state, so a group read back from storage can be archived and
// still be a valid record; only an undeclared value is rejected.
func HydrateNodeGroup(id NodeGroupID, status NodeGroupStatus, name string) (*NodeGroup, error) {
	if !contract.NodeGroupLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared node group status %q", status)
	}
	if id == "" {
		return nil, fmt.Errorf("node group id is required")
	}
	return &NodeGroup{ID: id, Name: name, status: status}, nil
}

// HydrateAgentIdentity rebuilds an Agent identity from persisted values.
//
// The public key fingerprint is required because an identity without one could never
// authenticate, and the key algorithm is checked against the declared set: an identity that
// claims an algorithm this build does not implement must not be loaded as if it were valid.
func HydrateAgentIdentity(id AgentIdentityID, status AgentIdentityStatus, nodeID NodeID, fingerprint string, algorithm AgentKeyAlgorithm) (*AgentIdentity, error) {
	if !contract.AgentIdentityLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared agent identity status %q", status)
	}
	if id == "" || nodeID == "" {
		return nil, fmt.Errorf("agent identity id and node id are required")
	}
	if fingerprint == "" {
		return nil, fmt.Errorf("agent identity %s has no public key fingerprint", id)
	}
	if !isKnownAgentKeyAlgorithm(algorithm) {
		return nil, fmt.Errorf("undeclared agent key algorithm %q", algorithm)
	}
	return &AgentIdentity{
		ID:                   id,
		NodeID:               nodeID,
		KeyAlgorithm:         algorithm,
		PublicKeyFingerprint: fingerprint,
		status:               status,
	}, nil
}

// HydrateEnrollment rebuilds a one-time bootstrap record from persisted values.
//
// The token plaintext is absent by construction: only its hash is stored, and this constructor
// has no parameter that could carry a plaintext token into the entity.
func HydrateEnrollment(id EnrollmentID, status EnrollmentStatus, nodeID NodeID) (*Enrollment, error) {
	if !contract.EnrollmentLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared enrollment status %q", status)
	}
	if id == "" || nodeID == "" {
		return nil, fmt.Errorf("enrollment id and node id are required")
	}
	return &Enrollment{ID: id, NodeID: nodeID, status: status}, nil
}

// HydratePlan rebuilds an immutable plan from persisted values.
//
// The fingerprint is required: a plan without one could never be approved or executed safely,
// so a row that lost it is treated as corrupt rather than as a plan with an empty fingerprint.
func HydratePlan(id PlanID, status PlanStatus, taskType string, risk RiskLevel, fingerprint string) (*Plan, error) {
	if !contract.PlanLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared plan status %q", status)
	}
	if !isKnownRisk(risk) {
		return nil, fmt.Errorf("undeclared risk level %q", risk)
	}
	if id == "" {
		return nil, fmt.Errorf("plan id is required")
	}
	if taskType == "" {
		return nil, fmt.Errorf("plan task type is required")
	}
	if fingerprint == "" {
		return nil, fmt.Errorf("plan %s has no fingerprint", id)
	}
	return &Plan{ID: id, TaskType: taskType, Risk: risk, Fingerprint: fingerprint, status: status}, nil
}

// HydrateApproval rebuilds an approval from persisted values.
//
// The plan fingerprint stored on the approval is not compared against the plan here; that check
// needs the plan and belongs to the approval decision path, which already performs it.
func HydrateApproval(id ApprovalID, status ApprovalStatus, planID PlanID, planFingerprint string) (*Approval, error) {
	if !contract.ApprovalLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared approval status %q", status)
	}
	if id == "" || planID == "" {
		return nil, fmt.Errorf("approval id and plan id are required")
	}
	if planFingerprint == "" {
		return nil, fmt.Errorf("approval %s has no plan fingerprint", id)
	}
	return &Approval{ID: id, PlanID: planID, PlanFingerprint: planFingerprint, status: status}, nil
}

// HydrateExport rebuilds export metadata from persisted values.
//
// The ZIP itself is not part of the entity, so an export whose package was already cleaned up
// still hydrates: only the lifecycle state and the format must be declared values.
func HydrateExport(id ExportID, status ExportStatus, format ExportFormat) (*Export, error) {
	if !contract.ExportLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared export status %q", status)
	}
	if !isKnownExportFormat(format) {
		return nil, fmt.Errorf("undeclared export format %q", format)
	}
	if id == "" {
		return nil, fmt.Errorf("export id is required")
	}
	return &Export{ID: id, Format: format, status: status}, nil
}

// HydrateTaskStep rebuilds one task step from persisted values.
//
// A step is hydrated independently of its task so a late step result can be read and validated
// without loading the whole aggregate first.
func HydrateTaskStep(stepID string, status TaskStepStatus, operation string) (*TaskStep, error) {
	if !contract.TaskStepLifecycleIsKnown(status) {
		return nil, fmt.Errorf("undeclared task step status %q", status)
	}
	if stepID == "" {
		return nil, fmt.Errorf("task step id is required")
	}
	if operation == "" {
		return nil, fmt.Errorf("task step %s has no operation", stepID)
	}
	return &TaskStep{StepID: stepID, Operation: operation, status: status}, nil
}
