package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// TaskStepConfirmationBinding is the canonical content a single-use write confirmation binds.
//
// The Control Plane hashes it when it issues a permit; the Agent recomputes it before invoking a
// privileged helper, and the helper recomputes it again from the signed request. Keeping one
// canonical form in the domain package stops the three parties from drifting apart on field order,
// sorting or names.
type TaskStepConfirmationBinding struct {
	TaskID            string   `json:"task_id"`
	Attempt           int64    `json:"attempt"`
	StepID            string   `json:"step_id"`
	SubOperation      int64    `json:"sub_operation"`
	AgentID           string   `json:"agent_id"`
	Operation         string   `json:"operation"`
	ParametersHash    string   `json:"parameters_hash"`
	PlanFingerprint   string   `json:"plan_fingerprint"`
	PlanBindingDigest string   `json:"plan_binding_digest"`
	ResourceIDs       []string `json:"resource_ids"`
}

// TaskStepConfirmationBindingDigest returns the canonical sha256 digest of one write binding.
//
// Resource identifiers are sorted into a copy so the digest does not depend on the caller's
// ordering while still covering the complete set. The JSON is written directly so the domain
// package keeps its existing dependency boundary.
func TaskStepConfirmationBindingDigest(binding TaskStepConfirmationBinding) (string, error) {
	resources := append([]string(nil), binding.ResourceIDs...)
	slices.Sort(resources)
	var builder strings.Builder
	builder.WriteString(`{"task_id":`)
	writeJSONString(&builder, binding.TaskID)
	builder.WriteString(`,"attempt":`)
	builder.WriteString(strconv.FormatInt(binding.Attempt, 10))
	builder.WriteString(`,"step_id":`)
	writeJSONString(&builder, binding.StepID)
	builder.WriteString(`,"sub_operation":`)
	builder.WriteString(strconv.FormatInt(binding.SubOperation, 10))
	builder.WriteString(`,"agent_id":`)
	writeJSONString(&builder, binding.AgentID)
	builder.WriteString(`,"operation":`)
	writeJSONString(&builder, binding.Operation)
	builder.WriteString(`,"parameters_hash":`)
	writeJSONString(&builder, binding.ParametersHash)
	builder.WriteString(`,"plan_fingerprint":`)
	writeJSONString(&builder, binding.PlanFingerprint)
	builder.WriteString(`,"plan_binding_digest":`)
	writeJSONString(&builder, binding.PlanBindingDigest)
	builder.WriteString(`,"resource_ids":[`)
	for index, id := range resources {
		if index > 0 {
			builder.WriteString(",")
		}
		writeJSONString(&builder, id)
	}
	builder.WriteString("]}")
	sum := sha256.Sum256([]byte(builder.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Validate checks the fields that must be present before the binding is hashed.
func (b TaskStepConfirmationBinding) Validate() error {
	if strings.TrimSpace(b.TaskID) == "" || strings.TrimSpace(b.StepID) == "" ||
		strings.TrimSpace(b.AgentID) == "" || strings.TrimSpace(b.Operation) == "" {
		return fmt.Errorf("write confirmation binding is missing an identity")
	}
	if b.Attempt <= 0 || b.SubOperation < 0 {
		return fmt.Errorf("write confirmation binding has an invalid attempt or sub-operation")
	}
	if strings.TrimSpace(b.ParametersHash) == "" || strings.TrimSpace(b.PlanFingerprint) == "" ||
		strings.TrimSpace(b.PlanBindingDigest) == "" || len(b.ResourceIDs) == 0 {
		return fmt.Errorf("write confirmation binding is missing a digest or resource")
	}
	return nil
}
