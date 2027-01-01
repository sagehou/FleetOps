package adapters

import (
	"context"
	"strings"
	"time"
)

// PlanBinding is the approved plan content a privileged adapter re-fingerprints.
//
// It carries the projection of the approved plan a task can reconstruct: its type, risk, target
// scopes, step identities, and the digests of the frozen impact snapshot the approval covered. The
// privileged adapter turns it into the helper's signed plan document, and the helper rebuilds the
// canonical plan with the same domain functions the plan service uses — deriving the parameter
// names, each step's reversibility and the approval requirement, and substituting the impact digest
// for the snapshot body — then recomputes the binding digest. A plan whose content does not bind to
// the published value is refused instead of executed.
type PlanBinding struct {
	// TaskType is the plan's task type, which is also the operation every step runs.
	TaskType string
	// Risk is the risk the Control Plane classified the plan at.
	Risk string
	// Targets are the plan's scope bindings in declaration order.
	Targets []PlanScope
	// Steps are the plan's steps in declaration order.
	Steps []PlanStepBinding
	// ImpactDigest is the content digest of the frozen impact snapshot the approval covered.
	ImpactDigest string
	// ImpactGraphVersion and ImpactCapturedAt are provenance context for the audit record.
	ImpactGraphVersion string
	ImpactCapturedAt   string
	// BindingDigest is the approved plan's domain.PlanBindingDigest: the content above with the
	// impact digest substituted for the snapshot body. A privileged adapter recomputes it.
	BindingDigest string
}

// PlanScope is one approved plan target.
type PlanScope struct {
	Type string
	ID   string
}

// PlanStepBinding is one approved plan step, without the values the Control Plane hashed away.
type PlanStepBinding struct {
	StepID         string
	Operation      string
	DependsOn      []string
	FailurePolicy  string
	ParametersHash string
}

// OperationBinding is the approved plan step one lifecycle call belongs to.
//
// The controlled-operation executor already knows which task, step and approved target it is
// executing, but the lifecycle interfaces take a typed reference only. A privileged adapter
// needs the binding as well: the helper must be able to prove *which approved work* asked for
// a mutation, and it refuses a call that cannot say. Carrying the binding explicitly keeps the
// interface unchanged (the in-process adapters ignore it) while making an anonymous
// privileged call impossible to express.
type OperationBinding struct {
	// TaskID is the durable task the step belongs to.
	TaskID string
	// StepID is the step identifier inside that task. It is audit detail, not a lookup key.
	StepID string
	// PlanFingerprint is the approved immutable plan digest.
	PlanFingerprint string
	// ResourceID is the approved stable identity of the concrete target.
	ResourceID string
	// Plan is the approved plan content the call is bound to. It is required by a privileged
	// adapter: a helper re-fingerprints it, so an operation without it is refused.
	Plan PlanBinding
	// Dropin is the exact content a drop-in step installs. It is separate from Plan because the
	// content is bound by its digest in the approved parameter hash, not by the plan projection.
	// A non-drop-in step leaves it nil.
	Dropin *DropinSpec
	// Confirmation is the short-lived single-use Control Plane permit for this exact write.
	// A privileged adapter refuses a call without one.
	Confirmation *WriteConfirmation
}

// WriteConfirmation is the short-lived single-use permit issued by the Control Plane for one
// fixed host write. It binds the task, attempt, step, fixed sub-operation, operation, parameter
// hash, plan digests and complete modified resource set through BindingDigest.
type WriteConfirmation struct {
	ConfirmationID string
	BindingDigest  string
	ExpiresAt      time.Time
	AuditID        string
	Attempt        int64
	SubOperation   int64
	ResourceIDs    []string
}

// Complete reports whether the binding carries everything a privileged adapter needs.
func (b OperationBinding) Complete() bool {
	if strings.TrimSpace(b.TaskID) == "" ||
		strings.TrimSpace(b.PlanFingerprint) == "" ||
		strings.TrimSpace(b.ResourceID) == "" {
		return false
	}
	return b.Plan.TaskType != "" && len(b.Plan.Targets) > 0 && len(b.Plan.Steps) > 0 &&
		b.Plan.ImpactDigest != "" && b.Plan.BindingDigest != ""
}

// bindingContextKey is an unexported struct type, so no other package can collide with it.
type bindingContextKey struct{}

// WithOperationBinding attaches the approved plan step to one adapter call.
func WithOperationBinding(ctx context.Context, binding OperationBinding) context.Context {
	return context.WithValue(ctx, bindingContextKey{}, binding)
}

// OperationBindingFrom returns the binding a caller attached, if any.
func OperationBindingFrom(ctx context.Context) (OperationBinding, bool) {
	binding, ok := ctx.Value(bindingContextKey{}).(OperationBinding)
	if !ok {
		return OperationBinding{}, false
	}
	return binding, true
}
