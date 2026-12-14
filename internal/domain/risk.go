package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Risk classification and plan fingerprinting (Issue #25).
//
// Risk policy is deliberately a pure domain function: the same operation, target set and impact
// snapshot must produce the same level from REST, CLI, Web and MCP. An adapter never chooses a
// risk level, and an operation this build does not know is refused instead of being assumed
// harmless.
//
// Classification is a *floor plus documented escalations*, never a caller-supplied value:
//
//   - read-only operations start at low;
//   - state-changing but reversible operations start at medium;
//   - deployment/update operations start at high;
//   - destructive or host-lifecycle operations start at critical;
//   - a group/instance target, a wide node set, an irreversible operation or a partial impact
//     snapshot raises the level by one, capped at critical.
//
// The reasons travel with the result so an approval screen and the audit chain can explain why a
// plan is high or critical instead of showing an unexplained label.

// OperationClass is the declared kind of a fixed operation.
type OperationClass string

// Operation classes, ordered from least to most severe.
const (
	OperationClassRead    OperationClass = "read"
	OperationClassOperate OperationClass = "operate"
	OperationClassDeploy  OperationClass = "deploy"
	OperationClassAdmin   OperationClass = "admin"
)

// operationClassRisk is the baseline risk of each class.
var operationClassRisk = map[OperationClass]RiskLevel{
	OperationClassRead:    contract.RiskLevelLow,
	OperationClassOperate: contract.RiskLevelMedium,
	OperationClassDeploy:  contract.RiskLevelHigh,
	OperationClassAdmin:   contract.RiskLevelCritical,
}

// operationVerbs maps the final segment of an operation (for example `systemd.restart`) to its
// class and whether a known reverse action exists. The map is the single declaration of the
// policy: adding an operation means adding its verb here, not branching in a handler.
//
// The verbs are intentionally generic because operations are named `<domain>.<verb>` or
// `<domain>.<object>.<verb>`. `systemd.restart`, `docker.container.restart` and
// `compose.service.restart` all classify the same way.
var operationVerbs = map[string]struct {
	class      OperationClass
	reversible bool
}{
	// Read-only inspection. These cannot change a target, so they never require approval.
	"get":      {class: OperationClassRead, reversible: true},
	"list":     {class: OperationClassRead, reversible: true},
	"read":     {class: OperationClassRead, reversible: true},
	"inspect":  {class: OperationClassRead, reversible: true},
	"status":   {class: OperationClassRead, reversible: true},
	"query":    {class: OperationClassRead, reversible: true},
	"diff":     {class: OperationClassRead, reversible: true},
	"discover": {class: OperationClassRead, reversible: true},
	"logs":     {class: OperationClassRead, reversible: true},
	"metrics":  {class: OperationClassRead, reversible: true},
	"snapshot": {class: OperationClassRead, reversible: true},

	// Reversible lifecycle operations.
	"start":    {class: OperationClassOperate, reversible: true},
	"stop":     {class: OperationClassOperate, reversible: true},
	"restart":  {class: OperationClassOperate, reversible: true},
	"reload":   {class: OperationClassOperate, reversible: true},
	"enable":   {class: OperationClassOperate, reversible: true},
	"disable":  {class: OperationClassOperate, reversible: true},
	"mask":     {class: OperationClassOperate, reversible: true},
	"unmask":   {class: OperationClassOperate, reversible: true},
	"pause":    {class: OperationClassOperate, reversible: true},
	"unpause":  {class: OperationClassOperate, reversible: true},
	"resume":   {class: OperationClassOperate, reversible: true},
	"refresh":  {class: OperationClassOperate, reversible: true},
	"sync":     {class: OperationClassOperate, reversible: true},
	"drain":    {class: OperationClassOperate, reversible: true},
	"cordon":   {class: OperationClassOperate, reversible: true},
	"uncordon": {class: OperationClassOperate, reversible: true},

	// Deployment and update operations. A declared rollback path makes them reversible; an
	// in-place schema migration does not, so it is escalated to critical.
	"install":   {class: OperationClassDeploy, reversible: true},
	"update":    {class: OperationClassDeploy, reversible: true},
	"upgrade":   {class: OperationClassDeploy, reversible: true},
	"pull":      {class: OperationClassDeploy, reversible: true},
	"push":      {class: OperationClassDeploy, reversible: true},
	"deploy":    {class: OperationClassDeploy, reversible: true},
	"up":        {class: OperationClassDeploy, reversible: true},
	"apply":     {class: OperationClassDeploy, reversible: true},
	"configure": {class: OperationClassDeploy, reversible: true},
	"scale":     {class: OperationClassDeploy, reversible: true},
	"rollback":  {class: OperationClassDeploy, reversible: true},
	"migrate":   {class: OperationClassDeploy, reversible: false},

	// Destructive or host-lifecycle operations. There is no implicit rollback.
	"delete":   {class: OperationClassAdmin, reversible: false},
	"remove":   {class: OperationClassAdmin, reversible: false},
	"purge":    {class: OperationClassAdmin, reversible: false},
	"prune":    {class: OperationClassAdmin, reversible: false},
	"wipe":     {class: OperationClassAdmin, reversible: false},
	"format":   {class: OperationClassAdmin, reversible: false},
	"reboot":   {class: OperationClassAdmin, reversible: false},
	"shutdown": {class: OperationClassAdmin, reversible: false},
	"poweroff": {class: OperationClassAdmin, reversible: false},
	"destroy":  {class: OperationClassAdmin, reversible: false},
	"reset":    {class: OperationClassAdmin, reversible: false},
	"truncate": {class: OperationClassAdmin, reversible: false},
	"detach":   {class: OperationClassAdmin, reversible: false},
	"unmount":  {class: OperationClassAdmin, reversible: false},
}

// RiskReason is a stable, language-neutral explanation for a risk decision.
type RiskReason string

// Declared risk escalation reasons.
const (
	RiskReasonBaseOperation     RiskReason = "base_operation_class"
	RiskReasonBroadScope        RiskReason = "broad_target_scope"
	RiskReasonManyTargets       RiskReason = "many_targets"
	RiskReasonIrreversible      RiskReason = "irreversible_operation"
	RiskReasonImpactDepthLimit  RiskReason = "impact_depth_limit_reached"
	RiskReasonLargeDirectImpact RiskReason = "large_direct_impact"
)

// RiskAssessment is the complete, explainable result of classifying a plan.
type RiskAssessment struct {
	Risk             RiskLevel
	OperationClass   OperationClass
	RequiresApproval bool
	Reasons          []RiskReason
}

// AssessRisk classifies one plan from its operations, targets and frozen impact snapshot.
//
// It never accepts a caller-supplied risk level. The maximum operation class sets the floor; only
// the documented escalations may raise it.
func AssessRisk(operations []string, targets []ResourceScope, impact ImpactSnapshot) (RiskAssessment, error) {
	if len(operations) == 0 {
		return RiskAssessment{}, errors.New("risk classification requires at least one operation")
	}
	if len(targets) == 0 {
		return RiskAssessment{}, errors.New("risk classification requires at least one target")
	}

	class := OperationClassRead
	baseline := contract.RiskLevelLow
	irreversible := false
	for _, operation := range operations {
		classified, reversible, err := ClassifyOperation(operation)
		if err != nil {
			return RiskAssessment{}, err
		}
		if operationClassRank(classified) > operationClassRank(class) {
			class = classified
			baseline = operationClassRisk[classified]
		}
		if !reversible {
			irreversible = true
		}
	}

	risk := baseline
	reasons := []RiskReason{RiskReasonBaseOperation}

	raise := func(reason RiskReason) {
		if risk == contract.RiskLevelCritical {
			return
		}
		risk = nextRiskLevel(risk)
		reasons = append(reasons, reason)
	}

	broad := false
	for _, target := range targets {
		if target.Type == contract.ScopeTypeNodeGroup || target.Type == contract.ScopeTypeInstance {
			broad = true
			break
		}
	}
	if broad {
		raise(RiskReasonBroadScope)
	}
	if len(targets) > 5 {
		raise(RiskReasonManyTargets)
	}
	if irreversible {
		raise(RiskReasonIrreversible)
	}
	if impact.DepthLimitReached {
		raise(RiskReasonImpactDepthLimit)
	}
	if len(impact.DirectlyChanged) > 50 {
		raise(RiskReasonLargeDirectImpact)
	}

	return RiskAssessment{
		Risk:             risk,
		OperationClass:   class,
		RequiresApproval: risk != contract.RiskLevelLow,
		Reasons:          reasons,
	}, nil
}

// ClassifyOperation returns the class and declared reversibility of one fixed operation.
//
// An unknown verb is refused. The refusal is the fail-closed rule: a future operation must be
// added to the catalogue before it can be planned, instead of inheriting whichever level happens
// to be the default.
func ClassifyOperation(operation string) (OperationClass, bool, error) {
	operation = strings.TrimSpace(operation)
	if operation == "" {
		return "", false, errors.New("operation is required")
	}
	if len(operation) > 128 {
		return "", false, fmt.Errorf("operation %q is longer than 128 bytes", operation)
	}
	if !stepIDSafePattern.MatchString(operation) {
		return "", false, fmt.Errorf("operation %q is not schema-safe", operation)
	}
	segments := strings.Split(operation, ".")
	if len(segments) < 2 {
		return "", false, fmt.Errorf("operation %q must name a domain and a verb", operation)
	}
	verb := segments[len(segments)-1]
	declared, ok := operationVerbs[verb]
	if !ok {
		return "", false, fmt.Errorf("operation %q uses the undeclared verb %q", operation, verb)
	}
	return declared.class, declared.reversible, nil
}

// IsOperationReversible reports whether the operation has a declared reverse action.
func IsOperationReversible(operation string) (bool, error) {
	_, reversible, err := ClassifyOperation(operation)
	return reversible, err
}

func operationClassRank(class OperationClass) int {
	switch class {
	case OperationClassRead:
		return 0
	case OperationClassOperate:
		return 1
	case OperationClassDeploy:
		return 2
	case OperationClassAdmin:
		return 3
	default:
		return -1
	}
}

func nextRiskLevel(risk RiskLevel) RiskLevel {
	switch risk {
	case contract.RiskLevelLow:
		return contract.RiskLevelMedium
	case contract.RiskLevelMedium:
		return contract.RiskLevelHigh
	default:
		return contract.RiskLevelCritical
	}
}

// PlanFingerprint computes the canonical fingerprint of a plan's material content.
//
// The fingerprint binds the task type, risk, target set, every step (operation, dependency,
// failure policy and parameter hash), declared reversibility and the frozen impact snapshot. It
// deliberately excludes the plan ID, status, approval/task binding and creation/observation
// instants: those are provenance, not content, so a retrying idempotency key can reproduce the
// same fingerprint while a changed target, parameter or impact cannot.
//
// The encoding is written here rather than delegated to encoding/json: the domain package is not
// allowed to depend on wire encoders (see layering_test.go), and a hand-written canonical form
// makes the "same content, same fingerprint" rule independent of a library's map ordering.
// PlanFingerprint is the approved plan digest: the content plus the frozen impact snapshot.
//
// The snapshot is hashed into the digest rather than only referenced, so a plan approved against
// one impact analysis cannot be executed against a different one.
func PlanFingerprint(plan *Plan) (string, error) {
	if plan == nil {
		return "", errors.New("plan is required")
	}
	var b strings.Builder
	writePlanContent(&b, plan)
	b.WriteString(`,"impact":`)
	writeImpact(&b, plan.Impact)
	b.WriteString("}")
	return sha256Digest([]byte(b.String())), nil
}

// PlanBindingDigest is the same canonical document with the impact snapshot represented by its
// content digest instead of its body.
//
// It exists so an executor can prove the content it runs is the content the Control Plane froze
// without receiving the snapshot itself: sha256 is not composable, so ImpactSnapshotDigest cannot
// be substituted into PlanFingerprint after the fact. The Control Plane publishes this digest
// beside the frozen plan; a holder with the plan content and the snapshot digest recomputes it and
// refuses on a mismatch (Issue #52).
func PlanBindingDigest(plan *Plan) (string, error) {
	if plan == nil {
		return "", errors.New("plan is required")
	}
	return PlanBindingDigestFor(plan, ImpactSnapshotDigest(plan.Impact))
}

// PlanBindingDigestFor is PlanBindingDigest for a holder that has the snapshot digest but not the
// snapshot itself, which is the position a privileged executor is in (Issue #52).
func PlanBindingDigestFor(plan *Plan, impactDigest string) (string, error) {
	if plan == nil {
		return "", errors.New("plan is required")
	}
	if impactDigest == "" {
		return "", errors.New("impact digest is required")
	}
	var b strings.Builder
	writePlanContent(&b, plan)
	b.WriteString(`,"impact_digest":`)
	writeJSONString(&b, impactDigest)
	b.WriteString("}")
	return sha256Digest([]byte(b.String())), nil
}

// writePlanContent writes the canonical pre-image every plan digest shares: the task type, risk,
// approval flags, target scopes and steps, with the impact snapshot left to the caller. Both
// digests are built from it, so the two can never drift apart in field order or encoding.
func writePlanContent(b *strings.Builder, plan *Plan) {
	b.WriteString(`{"task_type":`)
	writeJSONString(b, plan.TaskType)
	b.WriteString(`,"risk":`)
	writeJSONString(b, string(plan.Risk))
	b.WriteString(`,"requires_approval":`)
	writeJSONBool(b, plan.RequiresApproval)
	b.WriteString(`,"dry_run_only":`)
	writeJSONBool(b, plan.DryRunOnly)
	b.WriteString(`,"targets":[`)
	targets := canonicalScopes(plan.Targets)
	for i, target := range targets {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"scope_type":`)
		writeJSONString(b, string(target.Type))
		b.WriteString(`,"scope_id":`)
		writeJSONString(b, target.ID)
		b.WriteString("}")
	}
	b.WriteString(`],"steps":[`)
	steps := canonicalSteps(plan.Steps)
	for i, step := range steps {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"step_id":`)
		writeJSONString(b, step.StepID)
		b.WriteString(`,"operation":`)
		writeJSONString(b, step.Operation)
		b.WriteString(`,"depends_on":[`)
		for j, dependency := range step.DependsOn {
			if j > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, dependency)
		}
		b.WriteString(`],"failure_policy":`)
		writeJSONString(b, string(step.FailurePolicy))
		b.WriteString(`,"parameters_hash":`)
		writeJSONString(b, step.ParametersHash)
		b.WriteString(`,"parameter_names":[`)
		for j, name := range step.ParameterNames {
			if j > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, name)
		}
		b.WriteString(`],"reversible":`)
		writeJSONBool(b, step.Reversible)
		b.WriteString("}")
	}
}

// PlanTargetsDigest returns the canonical content digest of a plan's target set.
//
// It is the supersession key: two plans with the same task type and the same set of target
// scopes are versions of one intent even when their steps or parameters differ. The scope order
// and duplicate entries do not matter, exactly as they do not matter to the plan fingerprint.
func PlanTargetsDigest(targets []ResourceScope) string {
	var b strings.Builder
	b.WriteString("[")
	scopes := canonicalScopes(targets)
	first := true
	for index, scope := range scopes {
		if index > 0 && scope == scopes[index-1] {
			continue
		}
		if !first {
			b.WriteString(",")
		}
		first = false
		b.WriteString(`{"scope_type":`)
		writeJSONString(&b, string(scope.Type))
		b.WriteString(`,"scope_id":`)
		writeJSONString(&b, scope.ID)
		b.WriteString("}")
	}
	b.WriteString("]")
	return sha256Digest([]byte(b.String()))
}

// HashParameters returns the canonical parameter hash stored on a plan step.
//
// Raw values are never persisted: only this digest travels with the plan, so a secret can bind
// an approval without being copied into storage, an audit event or a task row.
func HashParameters(parameters map[string]any) (string, error) {
	var b strings.Builder
	if err := writeParameterValue(&b, parameters); err != nil {
		return "", err
	}
	return sha256Digest([]byte(b.String())), nil
}

// MergeParameters applies plan-level parameter defaults to one step, with step values winning.
//
// PlanCreate carries both a plan-level map and per-step maps. Treating the plan-level map as
// defaults gives it a deterministic meaning without storing a second copy of the values: each
// step's parameter hash binds the effective set.
func MergeParameters(defaults, step map[string]any) map[string]any {
	if len(defaults) == 0 && len(step) == 0 {
		return map[string]any{}
	}
	merged := make(map[string]any, len(defaults)+len(step))
	for key, value := range defaults {
		merged[key] = value
	}
	for key, value := range step {
		merged[key] = value
	}
	return merged
}

type canonicalScope struct {
	Type ScopeType
	ID   string
}

type canonicalStep struct {
	StepID         string
	Operation      string
	DependsOn      []string
	FailurePolicy  TaskStepFailurePolicy
	ParametersHash string
	ParameterNames []string
	Reversible     bool
}

type canonicalImpactedResource struct {
	ResourceID ResourceID
	Kind       ResourceKind
	Confidence ImpactConfidence
	Path       []ResourceID
}

type canonicalBlockedRelationship struct {
	From             ResourceID
	To               ResourceID
	RelationshipType RelationshipType
	Visibility       ResourceVisibility
	Source           RelationshipSource
}

func canonicalScopes(scopes []ResourceScope) []canonicalScope {
	out := make([]canonicalScope, 0, len(scopes))
	for _, scope := range scopes {
		out = append(out, canonicalScope(scope))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func canonicalSteps(steps []PlanStep) []canonicalStep {
	out := make([]canonicalStep, 0, len(steps))
	for _, step := range steps {
		dependencies := append([]string(nil), step.DependsOn...)
		sort.Strings(dependencies)
		if dependencies == nil {
			dependencies = []string{}
		}
		names := append([]string(nil), step.ParameterNames...)
		sort.Strings(names)
		if names == nil {
			names = []string{}
		}
		out = append(out, canonicalStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      dependencies,
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
			ParameterNames: names,
			Reversible:     step.Reversible,
		})
	}
	return out
}

func canonicalImpacted(resources []ImpactedResource) []canonicalImpactedResource {
	out := make([]canonicalImpactedResource, 0, len(resources))
	for _, resource := range resources {
		path := append([]ResourceID(nil), resource.Path...)
		if path == nil {
			path = []ResourceID{}
		}
		out = append(out, canonicalImpactedResource{
			ResourceID: resource.ResourceID,
			Kind:       resource.Kind,
			Confidence: resource.Confidence,
			Path:       path,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ResourceID != out[j].ResourceID {
			return out[i].ResourceID < out[j].ResourceID
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

func canonicalRelationships(relationships []ResourceRelationship) []canonicalBlockedRelationship {
	out := make([]canonicalBlockedRelationship, 0, len(relationships))
	for _, relationship := range relationships {
		out = append(out, canonicalBlockedRelationship{
			From:             relationship.FromResourceID,
			To:               relationship.ToResourceID,
			RelationshipType: relationship.RelationshipType,
			Visibility:       relationship.Visibility,
			Source:           relationship.Source,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		if out[i].To != out[j].To {
			return out[i].To < out[j].To
		}
		return out[i].RelationshipType < out[j].RelationshipType
	})
	return out
}

func writeImpact(b *strings.Builder, impact ImpactSnapshot) {
	b.WriteString(`{"directly_changed":[`)
	writeImpacted(b, canonicalImpacted(impact.DirectlyChanged))
	b.WriteString(`],"indirectly_affected":[`)
	writeImpacted(b, canonicalImpacted(impact.IndirectlyAffected))
	b.WriteString(`],"depth_limit_reached":`)
	writeJSONBool(b, impact.DepthLimitReached)
	b.WriteString(`,"blocked_relationships":[`)
	relationships := canonicalRelationships(impact.BlockedRelationships)
	for i, relationship := range relationships {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"from":`)
		writeJSONString(b, relationship.From)
		b.WriteString(`,"to":`)
		writeJSONString(b, relationship.To)
		b.WriteString(`,"type":`)
		writeJSONString(b, string(relationship.RelationshipType))
		b.WriteString(`,"visibility":`)
		writeJSONString(b, string(relationship.Visibility))
		b.WriteString(`,"source":`)
		writeJSONString(b, string(relationship.Source))
		b.WriteString("}")
	}
	b.WriteString("]}")
}

func writeImpacted(b *strings.Builder, resources []canonicalImpactedResource) {
	for i, resource := range resources {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"resource_id":`)
		writeJSONString(b, resource.ResourceID)
		b.WriteString(`,"kind":`)
		writeJSONString(b, string(resource.Kind))
		b.WriteString(`,"confidence":`)
		writeJSONString(b, string(resource.Confidence))
		b.WriteString(`,"path":[`)
		for j, id := range resource.Path {
			if j > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, id)
		}
		b.WriteString("]}")
	}
}

// writeParameterValue writes a deterministic JSON form of a decoded parameter value.
//
// Only values a JSON request can carry are accepted. Anything else is refused rather than
// formatted with a Go-specific representation that another process could not reproduce.
func writeParameterValue(b *strings.Builder, value any) error {
	switch typed := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		writeJSONBool(b, typed)
	case string:
		writeJSONString(b, typed)
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return errors.New("parameter values must be finite numbers")
		}
		b.WriteString(strconv.FormatFloat(typed, 'g', -1, 64))
	case float32:
		value64 := float64(typed)
		if math.IsNaN(value64) || math.IsInf(value64, 0) {
			return errors.New("parameter values must be finite numbers")
		}
		b.WriteString(strconv.FormatFloat(value64, 'g', -1, 32))
	case int:
		b.WriteString(strconv.FormatInt(int64(typed), 10))
	case int8:
		b.WriteString(strconv.FormatInt(int64(typed), 10))
	case int16:
		b.WriteString(strconv.FormatInt(int64(typed), 10))
	case int32:
		b.WriteString(strconv.FormatInt(int64(typed), 10))
	case int64:
		b.WriteString(strconv.FormatInt(typed, 10))
	case uint:
		b.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint8:
		b.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint16:
		b.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint32:
		b.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint64:
		b.WriteString(strconv.FormatUint(typed, 10))
	case []any:
		b.WriteString("[")
		for i, entry := range typed {
			if i > 0 {
				b.WriteString(",")
			}
			if err := writeParameterValue(b, entry); err != nil {
				return err
			}
		}
		b.WriteString("]")
	case []string:
		b.WriteString("[")
		for i, entry := range typed {
			if i > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, entry)
		}
		b.WriteString("]")
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		b.WriteString("{")
		for i, key := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, key)
			b.WriteString(":")
			if err := writeParameterValue(b, typed[key]); err != nil {
				return err
			}
		}
		b.WriteString("}")
	case map[string]string:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		b.WriteString("{")
		for i, key := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			writeJSONString(b, key)
			b.WriteString(":")
			writeJSONString(b, typed[key])
		}
		b.WriteString("}")
	default:
		return fmt.Errorf("parameter value of type %T is not JSON-compatible", value)
	}
	return nil
}

func writeJSONString(b *strings.Builder, value string) {
	b.WriteString(strconv.Quote(value))
}

func writeJSONBool(b *strings.Builder, value bool) {
	if value {
		b.WriteString("true")
		return
	}
	b.WriteString("false")
}

func sha256Digest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}
