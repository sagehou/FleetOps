package adapters

import (
	"context"
	"strings"
)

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
}

// Complete reports whether the binding carries everything a privileged adapter needs.
func (b OperationBinding) Complete() bool {
	return strings.TrimSpace(b.TaskID) != "" &&
		strings.TrimSpace(b.PlanFingerprint) != "" &&
		strings.TrimSpace(b.ResourceID) != ""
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
