package domain_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// bundleProperty and bundleSchema describe the minimal component-schema shape the contract
// tests read. Keeping them at package scope lets helper functions resolve $refs.
type bundleProperty struct {
	Ref                  string          `json:"$ref"`
	Type                 any             `json:"type"`
	Pattern              string          `json:"pattern"`
	Examples             []string        `json:"examples"`
	Default              string          `json:"x-fleetops-default"`
	Supported            []string        `json:"x-fleetops-supported-values"`
	MinLength            int             `json:"minLength"`
	MaxLength            int             `json:"maxLength"`
	MaxProperties        int             `json:"maxProperties"`
	PropertyNames        *bundleProperty `json:"propertyNames"`
	AdditionalProperties json.RawMessage `json:"additionalProperties"`
}

type bundleSchema struct {
	Type                 string                    `json:"type"`
	Pattern              string                    `json:"pattern"`
	Examples             []string                  `json:"examples"`
	Default              string                    `json:"x-fleetops-default"`
	Supported            any                       `json:"x-fleetops-supported-values"`
	Required             []string                  `json:"required"`
	AdditionalProperties *bool                     `json:"additionalProperties"`
	Properties           map[string]bundleProperty `json:"properties"`
}

type bundleDocumentComponents struct {
	Schemas map[string]bundleSchema `json:"schemas"`
}

type bundleDocument struct {
	Components bundleDocumentComponents `json:"components"`
}

// contractManifest mirrors the parts of contracts/generated/contract.manifest.json that the
// tests compare against. The manifest is generated from the OpenAPI document by
// tools/contract-gen, so agreement here means "code matches the published contract".
type contractManifest struct {
	OpenAPI       string                 `json:"openapi"`
	APIVersion    string                 `json:"api_version"`
	Source        string                 `json:"source"`
	Enums         []manifestEnum         `json:"enums"`
	StateMachines []manifestStateMachine `json:"state_machines"`
	Operations    []manifestOperation    `json:"operations"`
}

type manifestEnum struct {
	Schema     string   `json:"schema"`
	GoType     string   `json:"go_type"`
	TS         string   `json:"ts_type"`
	Values     []string `json:"values"`
	Extensible bool     `json:"extensible"`
}

type manifestStateMachine struct {
	Schema        string   `json:"schema"`
	Machine       string   `json:"machine"`
	Initial       string   `json:"initial"`
	Terminal      []string `json:"terminal"`
	UnknownStates []string `json:"unknown_states"`
	States        []string `json:"states"`
	Transitions   []struct {
		From    string `json:"from"`
		To      string `json:"to"`
		Trigger string `json:"trigger"`
	} `json:"transitions"`
	Guarded []struct {
		From    string `json:"from"`
		To      string `json:"to"`
		Trigger string `json:"trigger"`
		Guard   string `json:"guard"`
	} `json:"guarded"`
}

type manifestOperation struct {
	OperationID     string   `json:"operation_id"`
	Method          string   `json:"method"`
	Path            string   `json:"path"`
	Tag             string   `json:"tag"`
	Deprecated      bool     `json:"deprecated"`
	ProblemStatuses []string `json:"problem_statuses"`
}

func loadManifest(t *testing.T) contractManifest {
	t.Helper()
	path := filepath.Join(repoRoot(t), "contracts", "generated", "contract.manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest contractManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	return manifest
}

// TestManifestIsOpenAPI31 keeps the generated contract anchored to OpenAPI 3.1 as Issue #3 requires.
func TestManifestIsOpenAPI31(t *testing.T) {
	manifest := loadManifest(t)
	if manifest.OpenAPI != "3.1.0" {
		t.Fatalf("manifest openapi = %q, want 3.1.0", manifest.OpenAPI)
	}
	if manifest.Source != "api/openapi/fleetops.v1.yaml" {
		t.Fatalf("manifest source = %q", manifest.Source)
	}
}

// TestEnumUnionsMatchContract compares every generated Go union against the manifest, which is
// what makes "the enum in the code equals the enum in the contract" checkable in CI.
func TestEnumUnionsMatchContract(t *testing.T) {
	manifest := loadManifest(t)
	goUnions := map[string][]string{
		"ErrorCode":             toStrings(contract.ErrorCodeValues),
		"NodeStatus":            toStrings(contract.NodeStatusValues),
		"NodeGroupStatus":       toStrings(contract.NodeGroupStatusValues),
		"AgentIdentityStatus":   toStrings(contract.AgentIdentityStatusValues),
		"AgentCapabilityKind":   toStrings(contract.AgentCapabilityKindValues),
		"AgentCapabilityStatus": toStrings(contract.AgentCapabilityStatusValues),
		"AgentKeyAlgorithm":     toStrings(contract.AgentKeyAlgorithmValues),
		"EnrollmentStatus":      toStrings(contract.EnrollmentStatusValues),
		"PrincipalKind":         toStrings(contract.PrincipalKindValues),
		"ScopeType":             toStrings(contract.ScopeTypeValues),
		"RiskLevel":             toStrings(contract.RiskLevelValues),
		"TaskStatus":            toStrings(contract.TaskStatusValues),
		"StepStatus":            toStrings(contract.StepStatusValues),
		"TaskStepFailurePolicy": toStrings(contract.TaskStepFailurePolicyValues),
		"PlanStatus":            toStrings(contract.PlanStatusValues),
		"ApprovalStatus":        toStrings(contract.ApprovalStatusValues),
		"StepUpMethod":          toStrings(contract.StepUpMethodValues),
		"AuditOutcome":          toStrings(contract.AuditOutcomeValues),
		"ImpactConfidence":      toStrings(contract.ImpactConfidenceValues),
		"MetricKind":            toStrings(contract.MetricKindValues),
		"MetricCategory":        toStrings(contract.MetricCategoryValues),
		"MetricUnit":            toStrings(contract.MetricUnitValues),
		"SamplingTier":          toStrings(contract.SamplingTierValues),
		"UploadTier":            toStrings(contract.UploadTierValues),
		"Severity":              toStrings(contract.SeverityValues),
		"EventType":             toStrings(contract.EventTypeValues),
		"ResourceKind":          toStrings(contract.ResourceKindValues),
		// Issue #17 discovery lifecycle. The Agent reports observations and a human decides
		// what they mean, so the state vocabulary is contract-owned like every other one.
		"DiscoveryState":        toStrings(contract.DiscoveryStateValues),
		"CollectorAvailability": toStrings(contract.CollectorAvailabilityValues),
		"ResourceVisibility":    toStrings(contract.ResourceVisibilityValues),
		"RelationshipType":      toStrings(contract.RelationshipTypeValues),
		"RelationshipSource":    toStrings(contract.RelationshipSourceValues),
		// Issue #19 log vocabularies. They are contract-owned so the Agent, REST and
		// WebSocket surfaces cannot drift from each other.
		"LogSourceKind":         toStrings(contract.LogSourceKindValues),
		"LogStreamName":         toStrings(contract.LogStreamNameValues),
		"CollectionPolicyScope": toStrings(contract.CollectionPolicyScopeValues),
		"Sensitivity":           toStrings(contract.SensitivityValues),
		"RedactionProfile":      toStrings(contract.RedactionProfileValues),
		"RedactionRule":         toStrings(contract.RedactionRuleValues),
		"HealthState":           toStrings(contract.HealthStateValues),
		"TimeFormatPreference":  toStrings(contract.TimeFormatPreferenceValues),
		"SortOrder":             toStrings(contract.SortOrderValues),
		// Issue #8 authentication vocabularies.
		"UserStatus":  toStrings(contract.UserStatusValues),
		"MfaMethod":   toStrings(contract.MFAMethodValues),
		"MfaNextStep": toStrings(contract.MFANextStepValues),
		"UserRole":    toStrings(contract.UserRoleValues),
		// Evidence export and MCP metadata vocabularies are contract-owned too, so a drift in
		// either must fail here rather than surface as a runtime mismatch in an adapter.
		"ExportStatus":            toStrings(contract.ExportStatusValues),
		"ExportFormat":            toStrings(contract.ExportFormatValues),
		"ManifestEntryStatus":     toStrings(contract.ManifestEntryStatusValues),
		"SubscriptionLeaseStatus": toStrings(contract.SubscriptionLeaseStatusValues),
		"McpProtocolRevision":     toStrings(contract.MCPProtocolRevisionValues),
		"McpTransport":            toStrings(contract.MCPTransportValues),
		"McpRequestRejectionCode": toStrings(contract.MCPRequestRejectionCodeValues),
		// Issue #37 MCP Agent credential vocabularies.
		"AgentCredentialKind":    toStrings(contract.AgentCredentialKindValues),
		"AgentCredentialStatus":  toStrings(contract.AgentCredentialStatusValues),
		"ReconciliationDecision": toStrings(contract.ReconciliationDecisionValues),
		"ReconciliationOutcome":  toStrings(contract.ReconciliationOutcomeValues),
	}

	manifestBySchema := make(map[string]manifestEnum, len(manifest.Enums))
	for _, entry := range manifest.Enums {
		manifestBySchema[entry.Schema] = entry
	}

	for schema, goValues := range goUnions {
		entry, ok := manifestBySchema[schema]
		if !ok {
			t.Errorf("manifest is missing enum %q that the Go contract declares", schema)
			continue
		}
		if !equalStringSlices(goValues, entry.Values) {
			t.Errorf("%s: Go union %v != contract %v", schema, goValues, entry.Values)
		}
	}
	// Every contract enum must have a Go union, otherwise an adapter would have to invent one.
	for schema := range manifestBySchema {
		if _, ok := goUnions[schema]; !ok {
			t.Errorf("contract enum %q has no Go union check", schema)
		}
	}
}

// TestStateMachineTablesMatchContract rebuilds each machine from the contract vocabulary and
// compares it with the manifest, including the initial and terminal states.
func TestStateMachineTablesMatchContract(t *testing.T) {
	manifest := loadManifest(t)
	build := func(machine string, initial string, terminal []string, unknown []string, transitions []contractTransitionInput) {
		t.Helper()
		var want *manifestStateMachine
		for index := range manifest.StateMachines {
			if manifest.StateMachines[index].Machine == machine {
				want = &manifest.StateMachines[index]
				break
			}
		}
		if want == nil {
			t.Errorf("manifest is missing state machine %q", machine)
			return
		}
		if want.Initial != initial {
			t.Errorf("%s initial = %q, want %q", machine, initial, want.Initial)
		}
		if !equalStringSlices(terminal, want.Terminal) {
			t.Errorf("%s terminal = %v, want %v", machine, terminal, want.Terminal)
		}
		if !equalStringSlices(unknown, want.UnknownStates) {
			t.Errorf("%s unknown = %v, want %v", machine, unknown, want.UnknownStates)
		}
		if len(transitions) != len(want.Transitions) {
			t.Errorf("%s has %d transitions, contract declares %d", machine, len(transitions), len(want.Transitions))
			return
		}
		for index, transition := range transitions {
			expected := want.Transitions[index]
			if transition.From != expected.From || transition.To != expected.To || transition.Trigger != expected.Trigger {
				t.Errorf("%s transition %d = %+v, want %+v", machine, index, transition, expected)
			}
		}
	}

	build("NodeLifecycle", string(contract.NodeLifecycleInitial), toStrings(contract.NodeLifecycleTerminal), nil,
		nodeTransitions())
	build("TaskLifecycle", string(contract.TaskLifecycleInitial), toStrings(contract.TaskLifecycleTerminal), toStrings(contract.TaskLifecycleUnknown),
		taskTransitions())
	build("PlanLifecycle", string(contract.PlanLifecycleInitial), toStrings(contract.PlanLifecycleTerminal), nil,
		planTransitions())
	build("ApprovalLifecycle", string(contract.ApprovalLifecycleInitial), toStrings(contract.ApprovalLifecycleTerminal), nil,
		approvalTransitions())
	build("AgentIdentityLifecycle", string(contract.AgentIdentityLifecycleInitial), toStrings(contract.AgentIdentityLifecycleTerminal), nil,
		agentTransitions())
	build("EnrollmentLifecycle", string(contract.EnrollmentLifecycleInitial), toStrings(contract.EnrollmentLifecycleTerminal), nil,
		enrollmentTransitions())
	build("ExportLifecycle", string(contract.ExportLifecycleInitial), toStrings(contract.ExportLifecycleTerminal), nil,
		exportTransitions())
	build("SubscriptionLeaseLifecycle", string(contract.SubscriptionLeaseLifecycleInitial), toStrings(contract.SubscriptionLeaseLifecycleTerminal), nil,
		leaseTransitions())
}

// TestGuardedTransitionsMatchContract pins the Legal Hold escape hatch: `expired` stays
// terminal for every ordinary trigger, and the only way out is the guarded release.
func TestGuardedTransitionsMatchContract(t *testing.T) {
	manifest := loadManifest(t)
	var exportMachine *manifestStateMachine
	for index := range manifest.StateMachines {
		if manifest.StateMachines[index].Machine == "ExportLifecycle" {
			exportMachine = &manifest.StateMachines[index]
			break
		}
	}
	if exportMachine == nil {
		t.Fatal("manifest is missing ExportLifecycle")
	}
	if !slices.Contains(exportMachine.Terminal, "expired") {
		t.Fatalf("expired must stay terminal, terminal=%v", exportMachine.Terminal)
	}
	for _, transition := range exportMachine.Transitions {
		if transition.From == "expired" {
			t.Fatalf("expired must have no ordinary transition, found %+v", transition)
		}
	}
	if len(exportMachine.Guarded) != len(contract.ExportLifecycleGuarded) {
		t.Fatalf("guarded table size mismatch: manifest=%d go=%d",
			len(exportMachine.Guarded), len(contract.ExportLifecycleGuarded))
	}
	for index, guarded := range exportMachine.Guarded {
		goEntry := contract.ExportLifecycleGuarded[index]
		if guarded.From != string(goEntry.From) || guarded.To != string(goEntry.To) ||
			guarded.Trigger != goEntry.Trigger || guarded.Guard != goEntry.Guard {
			t.Fatalf("guarded entry %d mismatch: manifest=%+v go=%+v", index, guarded, goEntry)
		}
	}
	// Only ExportLifecycle may carry a guarded escape hatch today; anything else must be a
	// deliberate contract change reviewed here.
	for _, machine := range manifest.StateMachines {
		if machine.Machine == "ExportLifecycle" {
			continue
		}
		if len(machine.Guarded) != 0 {
			t.Fatalf("%s declares guarded transitions unexpectedly: %+v", machine.Machine, machine.Guarded)
		}
	}
}

// TestOperationsHaveStableErrorModel checks that every operation declares at least one problem
// status, so no endpoint can fail without a documented, code-carrying error shape.
func TestOperationsHaveStableErrorModel(t *testing.T) {
	manifest := loadManifest(t)
	if len(manifest.Operations) == 0 {
		t.Fatal("manifest contains no operations")
	}
	seen := make(map[string]string, len(manifest.Operations))
	for _, operation := range manifest.Operations {
		if operation.OperationID == "" {
			t.Errorf("%s %s has no operationId", operation.Method, operation.Path)
		}
		if other, duplicate := seen[operation.OperationID]; duplicate {
			t.Errorf("operationId %q is used by both %s and %s", operation.OperationID, other, operation.Path)
		}
		seen[operation.OperationID] = operation.Path
		if len(operation.ProblemStatuses) == 0 {
			t.Errorf("%s %s declares no application/problem+json response", operation.Method, operation.Path)
		}
		if len(operation.ProblemStatuses) > 0 && !slices.Contains(operation.ProblemStatuses, "422") && operation.Method != "GET" {
			// Mutations must be able to fail validation with a documented code.
			t.Errorf("%s %s is a mutation but declares no 422 validation response", operation.Method, operation.Path)
		}
	}
}

// TestProfileContractDeclaresIndependentFields pins the Profile preference contract: both fields
// exist separately, time zone is IANA-shaped, and locale supports auto.
func TestProfileContractDeclaresIndependentFields(t *testing.T) {
	// Examples and defaults live in x-fleetops-* extensions, so they are read by their
	// extension names: the contract is the source of truth, not a normalized copy.
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "contracts", "generated", "fleetops.v1.bundle.json"))
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	var bundle bundleDocument
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("parse bundle: %v", err)
	}

	preferences := bundle.Components.Schemas["ProfilePreferences"]
	localeRef, hasLocale := preferences.Properties["preferred_locale"]
	zoneRef, hasZone := preferences.Properties["timezone"]
	if !hasLocale || !hasZone {
		t.Fatalf("ProfilePreferences must declare preferred_locale and timezone separately")
	}
	if !contains(preferences.Required, "preferred_locale") || !contains(preferences.Required, "timezone") {
		t.Fatalf("both preferences must be required, got %v", preferences.Required)
	}
	// The bundle keeps property-level $refs, so resolve the named preference schemas before
	// asserting on their patterns, examples and documented defaults.
	locale := resolveSchemaRef(t, bundle.Components.Schemas, localeRef.Ref)
	zone := resolveSchemaRef(t, bundle.Components.Schemas, zoneRef.Ref)
	if !slices.Contains(locale.Examples, "auto") {
		t.Errorf("preferred_locale must document auto, got %v", locale.Examples)
	}
	if locale.Default != "auto" {
		t.Errorf("preferred_locale default = %q, want auto", locale.Default)
	}
	if !strings.Contains(zone.Pattern, "auto") {
		t.Errorf("timezone pattern must allow auto, got %q", zone.Pattern)
	}
	if !slices.Contains(zone.Examples, "Asia/Shanghai") {
		t.Errorf("timezone must document IANA identifiers, got %v", zone.Examples)
	}
	if zone.Default != "auto" {
		t.Errorf("timezone default = %q, want auto", zone.Default)
	}

	// The patch schema must accept both fields and forbid unknown ones, so an adapter cannot
	// smuggle an untyped preference through.
	update := bundle.Components.Schemas["ProfilePreferencesUpdate"]
	if update.AdditionalProperties == nil || *update.AdditionalProperties {
		t.Errorf("ProfilePreferencesUpdate must set additionalProperties: false")
	}
	if _, ok := update.Properties["preferred_locale"]; !ok {
		t.Errorf("ProfilePreferencesUpdate is missing preferred_locale")
	}
	if _, ok := update.Properties["timezone"]; !ok {
		t.Errorf("ProfilePreferencesUpdate is missing timezone")
	}
}

// contractTransitionInput is the shape shared by the generated transition tables.
type contractTransitionInput struct {
	From    string
	To      string
	Trigger string
}

func nodeTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.NodeLifecycleTransitions))
	for _, entry := range contract.NodeLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func taskTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.TaskLifecycleTransitions))
	for _, entry := range contract.TaskLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func planTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.PlanLifecycleTransitions))
	for _, entry := range contract.PlanLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func approvalTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.ApprovalLifecycleTransitions))
	for _, entry := range contract.ApprovalLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func agentTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.AgentIdentityLifecycleTransitions))
	for _, entry := range contract.AgentIdentityLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func exportTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.ExportLifecycleTransitions))
	for _, entry := range contract.ExportLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func leaseTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.SubscriptionLeaseLifecycleTransitions))
	for _, entry := range contract.SubscriptionLeaseLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

func enrollmentTransitions() []contractTransitionInput {
	out := make([]contractTransitionInput, 0, len(contract.EnrollmentLifecycleTransitions))
	for _, entry := range contract.EnrollmentLifecycleTransitions {
		out = append(out, contractTransitionInput{From: string(entry.From), To: string(entry.To), Trigger: entry.Trigger})
	}
	return out
}

// resolveSchemaRef follows one component $ref so tests can assert on the named schema.
func resolveSchemaRef(t *testing.T, schemas map[string]bundleSchema, ref string) bundleSchema {
	t.Helper()
	const prefix = "#/components/schemas/"
	if !strings.HasPrefix(ref, prefix) {
		t.Fatalf("unsupported $ref %q", ref)
	}
	name := strings.TrimPrefix(ref, prefix)
	resolved, ok := schemas[name]
	if !ok {
		t.Fatalf("unresolvable $ref %q", ref)
	}
	return resolved
}

func toStrings[T ~string](values []T) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, string(value))
	}
	return out
}

func equalStringSlices(left, right []string) bool {
	return slices.Equal(left, right)
}

func contains(values []string, want string) bool {
	return slices.Contains(values, want)
}

// TestManifestEnumsAreSorted keeps generated output stable and reviewable.
func TestManifestEnumsAreSorted(t *testing.T) {
	manifest := loadManifest(t)
	schemas := make([]string, 0, len(manifest.Enums))
	for _, entry := range manifest.Enums {
		schemas = append(schemas, entry.Schema)
	}
	if !slices.IsSorted(schemas) {
		t.Fatalf("manifest enums are not sorted: %v", schemas)
	}
}

// TestMetricBatchItemLabelsMatchMetricSampleAndStayOptional pins the #84 additive contract:
// MetricBatchItem has an optional labels map isomorphic to MetricSample.labels with the
// documented 32-key / 128-character bounds. A client generated from the old contract still
// validates because labels is absent from required.
func TestMetricBatchItemLabelsMatchMetricSampleAndStayOptional(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "contracts", "generated", "fleetops.v1.bundle.json"))
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	var bundle bundleDocument
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("parse bundle: %v", err)
	}
	item, ok := bundle.Components.Schemas["MetricBatchItem"]
	if !ok {
		t.Fatal("MetricBatchItem schema is missing")
	}
	sample, ok := bundle.Components.Schemas["MetricSample"]
	if !ok {
		t.Fatal("MetricSample schema is missing")
	}
	itemLabels, ok := item.Properties["labels"]
	if !ok {
		t.Fatal("MetricBatchItem.labels is missing")
	}
	sampleLabels, ok := sample.Properties["labels"]
	if !ok {
		t.Fatal("MetricSample.labels is missing")
	}
	if contains(item.Required, "labels") {
		t.Fatalf("MetricBatchItem.labels must be optional; required = %v", item.Required)
	}
	if itemLabels.Type != "object" || itemLabels.MaxProperties != 32 {
		t.Fatalf("MetricBatchItem.labels = type %v maxProperties %d, want object/32",
			itemLabels.Type, itemLabels.MaxProperties)
	}
	if itemLabels.PropertyNames == nil || itemLabels.PropertyNames.Type != "string" ||
		itemLabels.PropertyNames.MinLength != 1 || itemLabels.PropertyNames.MaxLength != 128 {
		t.Fatalf("MetricBatchItem.labels propertyNames = %+v, want string 1..128", itemLabels.PropertyNames)
	}
	var valueSchema bundleProperty
	if err := json.Unmarshal(itemLabels.AdditionalProperties, &valueSchema); err != nil {
		t.Fatalf("decode MetricBatchItem.labels additionalProperties: %v", err)
	}
	if valueSchema.Type != "string" || valueSchema.MaxLength != 128 {
		t.Fatalf("MetricBatchItem.labels values = %+v, want string maxLength 128", valueSchema)
	}
	samePropertyNames := itemLabels.PropertyNames != nil && sampleLabels.PropertyNames != nil &&
		itemLabels.PropertyNames.Type == sampleLabels.PropertyNames.Type &&
		itemLabels.PropertyNames.MinLength == sampleLabels.PropertyNames.MinLength &&
		itemLabels.PropertyNames.MaxLength == sampleLabels.PropertyNames.MaxLength
	if itemLabels.Type != sampleLabels.Type || itemLabels.MaxProperties != sampleLabels.MaxProperties ||
		!samePropertyNames ||
		string(itemLabels.AdditionalProperties) != string(sampleLabels.AdditionalProperties) {
		t.Fatalf("MetricBatchItem.labels is not isomorphic to MetricSample.labels")
	}
}
