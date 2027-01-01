// Package protocol defines the typed wire contract between the FleetOps Agent and the
// restricted privileged helper (Issue #52).
//
// The helper is a separate privileged program, not an elevated Agent. A request carries one
// operation from a closed catalogue, one concrete target and the approval binding that makes
// the call auditable. There is deliberately no field for a command, an argv slice, a path, an
// environment variable or a shell: those are not "validated and rejected", they cannot be
// expressed, and a decoder that refuses unknown fields proves it.
//
// The Agent signs the canonical request with its identity key under a dedicated ML-DSA
// context (SigningContext). The context separation matters: a signature the Control Plane
// accepts must never verify here, and a helper request must never verify as a Control Plane
// authorization.
package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Wire constants. They are part of the contract between the two binaries and are not tuning
// knobs: widening a request bound is a protocol change, not a configuration change.
const (
	// Version is the protocol version this build speaks. A mismatch is refused, never
	// interpreted: an upgraded helper and an old Agent must fail closed. Version 2 added the
	// signed plan projection the helper re-binds instead of trusting a format; version 3 added the
	// frozen impact digest and the plan binding digest it is bound through; version 4 added the
	// administrative systemd verbs and the bounded drop-in content envelope; version 5 requires
	// the short-lived single-use Control Plane write confirmation bound to one fixed invocation.
	Version = 5
	// SigningContext is the ML-DSA domain-separation context for a helper request.
	SigningContext = "fleetops-privileged-helper-v1"
	// MaxRequestBytes bounds one request frame, header included.
	MaxRequestBytes = 64 << 10
	// MaxResponseBytes bounds one response frame, header included.
	MaxResponseBytes = 8 << 10
	// MaxDetailBytes bounds the human-readable detail a response or an audit record carries.
	MaxDetailBytes = 512
	// MaxValidity bounds the authorization window of one request. It is deliberately the
	// same ceiling the signed Control Plane authorization uses: a helper call is immediate.
	MaxValidity = 5 * time.Minute
	// MaxClockSkew is the tolerated difference between the Agent's and the helper's clock.
	MaxClockSkew = 30 * time.Second
	// MinNonceLength and MaxNonceLength bound the single-use nonce.
	MinNonceLength = 16
	MaxNonceLength = 128
	// MaxIdentifierLength bounds every identifier a request carries.
	MaxIdentifierLength = 128
	// MaxTargetLength bounds a concrete target (container id or unit name).
	MaxTargetLength = 256
)

// fingerprintPattern matches the canonical plan/parameter digest form the Control Plane uses.
var fingerprintPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// TargetKind is the concrete host object a request addresses.
type TargetKind string

// Target kinds. The set is closed: a new kind is a protocol change reviewed with the catalogue.
const (
	// TargetKindContainer is one Docker container, addressed by the Engine's identifier.
	TargetKindContainer TargetKind = "container"
	// TargetKindSystemdUnit is one systemd service or timer, addressed by unit name.
	TargetKindSystemdUnit TargetKind = "systemd_unit"
)

// Valid reports whether the kind is declared.
func (k TargetKind) Valid() bool {
	switch k {
	case TargetKindContainer, TargetKindSystemdUnit:
		return true
	default:
		return false
	}
}

// ResourceKind maps a helper target kind onto the shared resource-kind vocabulary.
func (k TargetKind) ResourceKind() contract.ResourceKind {
	switch k {
	case TargetKindContainer:
		return contract.ResourceKindContainer
	case TargetKindSystemdUnit:
		return contract.ResourceKindSystemdUnit
	default:
		return ""
	}
}

// Operation is one entry of the helper's closed catalogue.
type Operation struct {
	// Name is the #21 catalogue name the Agent plans and the Control Plane audits.
	Name string
	// Verb is the only systemd/Engine verb this operation maps to.
	Verb string
	// Kind is the only target kind the operation addresses.
	Kind TargetKind
	// Parameters is the declared parameter schema. The helper re-derives the names for the plan
	// fingerprint from exactly this list, the same way the plan service does.
	Parameters []domain.OperationParameterSchema
}

// helperOperations is the complete set. It mirrors the single-object slice of the #21
// catalogue: Compose service operations fan out into container calls in the Agent, and
// package-manager operations are not routed through the helper in this release.
var helperOperations = []Operation{
	{Name: domain.OperationDockerStart, Verb: "start", Kind: TargetKindContainer, Parameters: resourceBindingParameters()},
	{Name: domain.OperationDockerStop, Verb: "stop", Kind: TargetKindContainer, Parameters: resourceBindingParameters()},
	{Name: domain.OperationDockerRestart, Verb: "restart", Kind: TargetKindContainer, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdStart, Verb: "start", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdStop, Verb: "stop", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdRestart, Verb: "restart", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdEnable, Verb: "enable", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdDisable, Verb: "disable", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdMask, Verb: "mask", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdUnmask, Verb: "unmask", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdDaemonReload, Verb: "daemon-reload", Kind: TargetKindSystemdUnit, Parameters: resourceBindingParameters()},
	{Name: domain.OperationSystemdDropinApply, Verb: "dropin-apply", Kind: TargetKindSystemdUnit, Parameters: dropinBindingParameters()},
}

// resourceBindingParameters is the one-parameter schema every catalogued lifecycle step declares.
func resourceBindingParameters() []domain.OperationParameterSchema {
	return []domain.OperationParameterSchema{{
		Name:      domain.OperationParameterResourceID,
		Kind:      domain.OperationParameterKindResourceID,
		Required:  true,
		MinLength: 1,
		MaxLength: 128,
	}}
}

// dropinBindingParameters mirrors the domain catalogue's closed drop-in schema.
func dropinBindingParameters() []domain.OperationParameterSchema {
	return []domain.OperationParameterSchema{
		{Name: domain.OperationParameterResourceID, Kind: domain.OperationParameterKindResourceID, Required: true, MinLength: 1, MaxLength: 128},
		{Name: domain.OperationParameterDropinName, Kind: domain.OperationParameterKindDropinName, Required: true, MinLength: 1, MaxLength: domain.MaxDropinNameLength},
		{Name: domain.OperationParameterDropinRevision, Kind: domain.OperationParameterKindSHA256, Required: true, MinLength: 71, MaxLength: 71},
		{Name: domain.OperationParameterDropinBefore, Kind: domain.OperationParameterKindSHA256, Required: true, MinLength: 6, MaxLength: 71},
	}
}

// Operations returns the catalogue in declaration order.
func Operations() []Operation {
	return append([]Operation(nil), helperOperations...)
}

// OperationFor resolves a catalogue entry.
func OperationFor(name string) (Operation, bool) {
	trimmed := strings.TrimSpace(name)
	for _, operation := range helperOperations {
		if operation.Name == trimmed {
			return operation, true
		}
	}
	return Operation{}, false
}

// Capability is one catalogued operation the helper can currently serve.
type Capability struct {
	Operation  string     `json:"operation"`
	TargetKind TargetKind `json:"target_kind"`
}

// CapabilitiesFor renders the served subset in catalogue order.
func CapabilitiesFor(served map[TargetKind]bool) []Capability {
	capabilities := make([]Capability, 0, len(helperOperations))
	for _, operation := range helperOperations {
		if served[operation.Kind] {
			capabilities = append(capabilities, Capability{
				Operation:  operation.Name,
				TargetKind: operation.Kind,
			})
		}
	}
	return capabilities
}

// DescribeOperation is the read-only handshake operation. It returns the protocol version and
// the catalogued operations the helper currently serves, so the Agent can refuse to start, or
// narrow the capabilities it advertises, instead of discovering the gap on the first task.
const DescribeOperation = "helper.describe"

// Request is one typed helper invocation.
//
// Every field is a bounded identifier, a timestamp or a digest. The signature is carried
// beside the canonical document, exactly as SignedAuthorization does, so the signed bytes can
// be produced without a circular encoding.
type Request struct {
	Version int `json:"version"`
	// RequestID is the caller's correlation id. It is echoed in the response and the audit
	// record, so an operator can join the Agent log, the helper journal and the task result.
	RequestID string `json:"request_id"`
	// AgentID and NodeID name the caller. They must match the helper's pinned configuration.
	AgentID string `json:"agent_id"`
	NodeID  string `json:"node_id"`
	// TaskID and StepID bind the call to one approved task step.
	TaskID string `json:"task_id"`
	StepID string `json:"step_id"`
	// Attempt and SubOperation identify the exact task attempt and fixed write index.
	Attempt      int64 `json:"attempt"`
	SubOperation int64 `json:"sub_operation"`
	// ResourceIDs is the complete modified resource set the confirmation binds.
	ResourceIDs []string `json:"resource_ids"`
	// ConfirmationID, ConfirmationBindingDigest and ConfirmationExpiresAt are the short-lived
	// single-use write permit issued by the Control Plane for this exact invocation.
	ConfirmationID            string `json:"confirmation_id"`
	ConfirmationBindingDigest string `json:"confirmation_binding_digest"`
	ConfirmationExpiresAt     string `json:"confirmation_expires_at"`
	// Operation is one catalogue name, never a command.
	Operation string `json:"operation"`
	// Target is the concrete object and the approved stable identity it must correspond to.
	Target Target `json:"target"`
	// Dropin is the exact approved content envelope for the drop-in operation. It is absent for
	// every other operation; a request that carries one where the catalogue does not declare it is
	// refused rather than ignored.
	Dropin *Dropin `json:"dropin,omitempty"`
	// Plan is the approved plan projection the helper re-binds. It carries everything a task can
	// reconstruct — the PlanFingerprint pre-image except the impact snapshot body, which travels as
	// its content digest — and the helper derives the rest (parameter names, reversibility,
	// approval requirement) with the same domain functions the plan service uses.
	Plan Plan `json:"plan"`
	// ParametersHash is the approved step parameter digest. The helper recomputes it from the
	// declared parameter schema and refuses a value that covers anything else.
	ParametersHash string `json:"parameters_hash"`
	// PlanFingerprint is the approved immutable plan digest. The helper recomputes it from the
	// signed Plan projection with the same domain algorithm the plan service uses, so a
	// mismatched fingerprint is a refusal rather than an opaque value in an audit record.
	PlanFingerprint string `json:"plan_fingerprint"`
	// IssuedAt, NotBefore and ExpiresAt bound the authorization window.
	IssuedAt  string `json:"issued_at"`
	NotBefore string `json:"not_before"`
	ExpiresAt string `json:"expires_at"`
	// Nonce makes the request single-use.
	Nonce string `json:"nonce"`
	// KeyFingerprint names the pinned Agent key that must verify the signature.
	KeyFingerprint string `json:"key_fingerprint"`
	// Signature is the base64url ML-DSA-65 signature over Canonical. It is never part of the
	// signed bytes.
	Signature string `json:"signature"`
}

// Target is the concrete host object plus the approved identity it must resolve to.
type Target struct {
	// Kind is the object kind. It must match the operation's declared kind.
	Kind TargetKind `json:"kind"`
	// ID is the Engine's container identifier or the systemd unit name. It is validated as an
	// identifier and never becomes an argv element, a path or a shell word.
	ID string `json:"id"`
	// ResourceID is the approved stable identity from the plan. The helper derives the same
	// identity from its own observation and refuses a mismatch, so the caller cannot point an
	// approved identity at a different object.
	ResourceID string `json:"resource_id"`
}

// Dropin is the exact approved drop-in content one request carries.
//
// It is bounded, validated and hashed before the helper writes anything. The request has no path
// field: the helper derives `<unit>.d/<name>` below its root and rejects a symlink or traversal. The
// content is data for systemd-analyze, never a command.
type Dropin struct {
	// Name is a validated file name, never a path.
	Name string `json:"name"`
	// Content is the exact UTF-8 body, at most domain.MaxDropinContentBytes.
	Content string `json:"content"`
	// Revision is the approved `sha256:<64 hex>` digest of Content.
	Revision string `json:"revision"`
	// Before is the expected prior digest, or "absent". Empty accepts the current state.
	Before string `json:"before,omitempty"`
}

// DropinResult is the bounded outcome of one apply. It carries hashes, never content.
type DropinResult struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	BeforeSHA256   string `json:"before_sha256"`
	AfterSHA256    string `json:"after_sha256"`
	Backup         bool   `json:"backup"`
	DaemonReloaded bool   `json:"daemon_reloaded"`
}

// canonicalRequest is the byte-stable projection covered by the signature.
//
// Field order is fixed by the struct declaration and every value is a string or an integer,
// so encoding/json cannot introduce map ordering or float formatting differences.
type canonicalRequest struct {
	Version                   int      `json:"version"`
	RequestID                 string   `json:"request_id"`
	AgentID                   string   `json:"agent_id"`
	NodeID                    string   `json:"node_id"`
	TaskID                    string   `json:"task_id"`
	StepID                    string   `json:"step_id"`
	Attempt                   int64    `json:"attempt"`
	SubOperation              int64    `json:"sub_operation"`
	ResourceIDs               []string `json:"resource_ids"`
	ConfirmationID            string   `json:"confirmation_id"`
	ConfirmationBindingDigest string   `json:"confirmation_binding_digest"`
	ConfirmationExpiresAt     string   `json:"confirmation_expires_at"`
	Operation                 string   `json:"operation"`
	Target                    Target   `json:"target"`
	Dropin                    *Dropin  `json:"dropin,omitempty"`
	Plan                      Plan     `json:"plan"`
	ParametersHash            string   `json:"parameters_hash"`
	PlanFingerprint           string   `json:"plan_fingerprint"`
	IssuedAt                  string   `json:"issued_at"`
	NotBefore                 string   `json:"not_before"`
	ExpiresAt                 string   `json:"expires_at"`
	Nonce                     string   `json:"nonce"`
	KeyFingerprint            string   `json:"key_fingerprint"`
}

// Canonical returns the deterministic bytes covered by the signature.
func (r Request) Canonical() ([]byte, error) {
	raw, err := json.Marshal(canonicalRequest{
		Version:                   r.Version,
		RequestID:                 r.RequestID,
		AgentID:                   r.AgentID,
		NodeID:                    r.NodeID,
		TaskID:                    r.TaskID,
		StepID:                    r.StepID,
		Attempt:                   r.Attempt,
		SubOperation:              r.SubOperation,
		ResourceIDs:               append([]string(nil), r.ResourceIDs...),
		ConfirmationID:            r.ConfirmationID,
		ConfirmationBindingDigest: r.ConfirmationBindingDigest,
		ConfirmationExpiresAt:     r.ConfirmationExpiresAt,
		Operation:                 r.Operation,
		Target:                    r.Target,
		Dropin:                    r.Dropin,
		Plan:                      r.Plan,
		ParametersHash:            r.ParametersHash,
		PlanFingerprint:           r.PlanFingerprint,
		IssuedAt:                  r.IssuedAt,
		NotBefore:                 r.NotBefore,
		ExpiresAt:                 r.ExpiresAt,
		Nonce:                     r.Nonce,
		KeyFingerprint:            r.KeyFingerprint,
	})
	if err != nil {
		return nil, fmt.Errorf("encode helper request: %w", err)
	}
	return raw, nil
}

// ParametersHash returns the digest of the declared parameter set for one approved resource.
//
// The catalogue declares exactly one parameter (`resource_id`). Recomputing the digest from
// the schema on both sides is what rejects a caller that hashes a free-form map: a request
// whose digest covers anything else does not match this value.
func ParametersHash(resourceID string) (string, error) {
	return domain.HashParameters(map[string]any{domain.OperationParameterResourceID: resourceID})
}

// ParametersHashFor returns the declared parameter digest for one operation.
//
// A drop-in step additionally binds its file name and exact content digest. The helper derives
// the values from the signed envelope, so a request whose digest covers a different name or
// revision is refused before any host access.
func ParametersHashFor(operation string, resourceID string, dropin *Dropin) (string, error) {
	parameters := map[string]any{domain.OperationParameterResourceID: resourceID}
	if operation == domain.OperationSystemdDropinApply {
		if dropin == nil {
			return "", fmt.Errorf("%w: the drop-in envelope is required", ErrParameterMismatch)
		}
		parameters[domain.OperationParameterDropinName] = dropin.Name
		parameters[domain.OperationParameterDropinRevision] = dropin.Revision
		before := strings.TrimSpace(dropin.Before)
		if before == "" {
			return "", fmt.Errorf("%w: the drop-in before digest is required", ErrParameterMismatch)
		}
		parameters[domain.OperationParameterDropinBefore] = before
	} else if dropin != nil {
		return "", fmt.Errorf("%w: operation %s carries no drop-in envelope", ErrParameterMismatch, operation)
	}
	return domain.HashParameters(parameters)
}

// Validate checks the request shape, the declared parameter binding and the validity window.
//
// The signature is verified separately: this function only proves that the document is
// well-formed enough to verify. A field the helper does not understand is an error, never
// ignored, so a protocol extension cannot smuggle an unchecked value past this build.
func (r Request) Validate(now time.Time) error {
	if r.Version != Version {
		return fmt.Errorf("%w: protocol version %d is not supported", ErrUnsupportedVersion, r.Version)
	}
	if err := validateIdentifier("request_id", r.RequestID); err != nil {
		return err
	}
	if err := validateIdentifier("agent_id", r.AgentID); err != nil {
		return err
	}
	if err := validateIdentifier("node_id", r.NodeID); err != nil {
		return err
	}
	if err := validateIdentifier("key_fingerprint", r.KeyFingerprint); err != nil {
		return err
	}
	if r.Signature == "" {
		return errors.New("request signature is required")
	}
	if len(r.Nonce) < MinNonceLength || len(r.Nonce) > MaxNonceLength {
		return fmt.Errorf("request nonce must be between %d and %d characters", MinNonceLength, MaxNonceLength)
	}
	if r.Operation == DescribeOperation {
		return r.validateDescribeShape()
	}
	if err := validateIdentifier("task_id", r.TaskID); err != nil {
		return err
	}
	if err := validateOptionalIdentifier("step_id", r.StepID); err != nil {
		return err
	}
	operation, ok := OperationFor(r.Operation)
	if !ok {
		return fmt.Errorf("%w: %q", ErrOperationNotAllowed, r.Operation)
	}
	if !fingerprintPattern.MatchString(r.PlanFingerprint) {
		return fmt.Errorf("%w: plan_fingerprint must be a sha256 digest", ErrPlanFingerprintInvalid)
	}
	if r.Target.Kind != TargetKindContainer && r.Target.Kind != TargetKindSystemdUnit {
		return fmt.Errorf("%w: %q", ErrTargetInvalid, r.Target.Kind)
	}
	if r.Target.Kind != operation.Kind {
		return fmt.Errorf("%w: %s targets %s, not %s", ErrTargetInvalid, operation.Name, operation.Kind, r.Target.Kind)
	}
	if err := validateTarget(r.Target); err != nil {
		return err
	}
	if err := validateDropin(r.Operation, r.Dropin); err != nil {
		return err
	}
	if err := validatePlanShape(r); err != nil {
		return err
	}
	expected, err := ParametersHashFor(r.Operation, r.Target.ResourceID, r.Dropin)
	if err != nil {
		return err
	}
	if r.ParametersHash != expected {
		return fmt.Errorf("%w: the digest does not cover the declared parameter schema", ErrParameterMismatch)
	}
	if r.Attempt < 1 {
		return fmt.Errorf("%w: attempt must be positive", ErrConfirmationInvalid)
	}
	if r.SubOperation < 0 || r.SubOperation > 1_000_000 {
		return fmt.Errorf("%w: sub_operation is outside the declared range", ErrConfirmationInvalid)
	}
	if len(r.ResourceIDs) == 0 || len(r.ResourceIDs) > 10 {
		return fmt.Errorf("%w: between 1 and 10 resource ids are required", ErrConfirmationInvalid)
	}
	for index, id := range r.ResourceIDs {
		if err := validateIdentifier("resource_id", id); err != nil {
			return fmt.Errorf("%w: %w", ErrConfirmationInvalid, err)
		}
		if index > 0 && r.ResourceIDs[index-1] >= id {
			return fmt.Errorf("%w: resource ids must be sorted and unique", ErrConfirmationInvalid)
		}
	}
	if err := validateIdentifier("confirmation_id", r.ConfirmationID); err != nil {
		return fmt.Errorf("%w: %w", ErrConfirmationInvalid, err)
	}
	if !fingerprintPattern.MatchString(r.ConfirmationBindingDigest) {
		return fmt.Errorf("%w: confirmation_binding_digest must be a sha256 digest", ErrConfirmationInvalid)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ConfirmationExpiresAt); err != nil {
		return fmt.Errorf("%w: confirmation_expires_at: %w", ErrConfirmationInvalid, err)
	}
	if len(r.ResourceIDs) != 1 || r.ResourceIDs[0] != r.Target.ResourceID {
		return fmt.Errorf("%w: the confirmation resource set must be exactly this target", ErrConfirmationMismatch)
	}

	return r.validateWindow(now)
}

// validateWindow enforces the bounded validity window and the tolerated clock skew.
func (r Request) validateWindow(now time.Time) error {
	issued, err := time.Parse(time.RFC3339Nano, r.IssuedAt)
	if err != nil {
		return fmt.Errorf("request issued_at: %w", err)
	}
	notBefore, err := time.Parse(time.RFC3339Nano, r.NotBefore)
	if err != nil {
		return fmt.Errorf("request not_before: %w", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, r.ExpiresAt)
	if err != nil {
		return fmt.Errorf("request expires_at: %w", err)
	}
	if !notBefore.After(issued.Add(-MaxClockSkew)) {
		return errors.New("request not_before precedes issued_at")
	}
	if !expires.After(notBefore) {
		return errors.New("request expires_at must follow not_before")
	}
	if expires.Sub(notBefore) > MaxValidity {
		return fmt.Errorf("request validity %s exceeds %s", expires.Sub(notBefore), MaxValidity)
	}
	if now.Before(notBefore.Add(-MaxClockSkew)) {
		return fmt.Errorf("%w: the request is not valid yet", ErrAuthorizationExpired)
	}
	if now.After(expires.Add(MaxClockSkew)) {
		return fmt.Errorf("%w: the request has expired", ErrAuthorizationExpired)
	}
	confirmationExpires, err := time.Parse(time.RFC3339Nano, r.ConfirmationExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: confirmation_expires_at: %w", ErrConfirmationInvalid, err)
	}
	if expires.After(confirmationExpires) {
		return fmt.Errorf("%w: the request outlives its write confirmation", ErrConfirmationInvalid)
	}
	if !now.Before(confirmationExpires) {
		return fmt.Errorf("%w: the write confirmation has expired", ErrConfirmationExpired)
	}
	return nil
}

// ExpiresAtTime returns the parsed expiry, or the zero time for an unparsable value.
func (r Request) ExpiresAtTime() time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, r.ExpiresAt)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// validateDescribeShape checks the handshake shape: it asks which catalogued operations this
// helper can serve, so it deliberately carries no target and no plan binding.
func (r Request) validateDescribeShape() error {
	if r.Target.Kind != "" || r.Target.ID != "" || r.Target.ResourceID != "" {
		return fmt.Errorf("%w: %s carries no target", ErrTargetInvalid, DescribeOperation)
	}
	if r.ParametersHash != "" || r.PlanFingerprint != "" || !r.Plan.Empty() || r.Dropin != nil ||
		r.Attempt != 0 || r.SubOperation != 0 || len(r.ResourceIDs) != 0 ||
		r.ConfirmationID != "" || r.ConfirmationBindingDigest != "" || r.ConfirmationExpiresAt != "" {
		return fmt.Errorf("%w: %s carries no plan or confirmation binding", ErrParameterMismatch, DescribeOperation)
	}
	return nil
}

// validateDropin enforces the closed drop-in envelope: the operation declares it, the name is a
// file name rather than a path, the body is bounded UTF-8 without NUL, and the signed revision is
// exactly the digest of the signed content. The helper repeats the path and protected-unit checks
// against its own root and policy.
func validateDropin(operation string, dropin *Dropin) error {
	if operation != domain.OperationSystemdDropinApply {
		if dropin != nil {
			return fmt.Errorf("%w: %s carries no drop-in envelope", ErrParameterMismatch, operation)
		}
		return nil
	}
	if dropin == nil {
		return fmt.Errorf("%w: %s requires a drop-in envelope", ErrParameterMismatch, operation)
	}
	if err := domain.ValidateDropinName(dropin.Name); err != nil {
		return fmt.Errorf("%w: %w", ErrTargetInvalid, err)
	}
	if len(dropin.Content) == 0 || len(dropin.Content) > domain.MaxDropinContentBytes {
		return fmt.Errorf("%w: drop-in content must be between 1 and %d bytes",
			ErrTargetInvalid, domain.MaxDropinContentBytes)
	}
	if !utf8.ValidString(dropin.Content) {
		return fmt.Errorf("%w: drop-in content must be valid UTF-8", ErrTargetInvalid)
	}
	if strings.ContainsRune(dropin.Content, 0) {
		return fmt.Errorf("%w: drop-in content must not contain NUL", ErrTargetInvalid)
	}
	if err := domain.ValidateSHA256Digest(dropin.Revision); err != nil {
		return fmt.Errorf("%w: drop-in revision: %w", ErrTargetInvalid, err)
	}
	sum := sha256.Sum256([]byte(dropin.Content))
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != dropin.Revision {
		return fmt.Errorf("%w: drop-in content digest is %s, the request approved %s",
			ErrParameterMismatch, got, dropin.Revision)
	}
	if before := strings.TrimSpace(dropin.Before); before != "" && before != "absent" && before != "unknown" {
		if err := domain.ValidateSHA256Digest(before); err != nil {
			return fmt.Errorf("%w: drop-in before digest: %w", ErrTargetInvalid, err)
		}
	}
	return nil
}

// validatePlanShape checks the plan projection the request claims, before the signature.
//
// The shapes are checked here so a malformed document is refused early; the fingerprint itself
// is recomputed only after the signature verifies, because a caller that has not proven who it
// is must not get a fingerprint oracle.
func validatePlanShape(r Request) error {
	if r.Plan.Empty() {
		return fmt.Errorf("%w: the request carries no approved plan projection", ErrPlanContentMismatch)
	}
	if r.StepID == "" {
		return fmt.Errorf("%w: a catalogue request must name the plan step it executes", ErrPlanContentMismatch)
	}
	if r.Plan.TaskType != r.Operation {
		return fmt.Errorf("%w: the plan task type %q does not describe %q",
			ErrPlanContentMismatch, r.Plan.TaskType, r.Operation)
	}
	if r.Plan.ImpactDigest == "" || r.Plan.PlanBindingDigest == "" {
		return fmt.Errorf("%w: the plan carries no impact digest or no binding digest",
			ErrPlanContentMismatch)
	}
	stepFound := false
	for _, step := range r.Plan.Steps {
		if step.StepID != r.StepID {
			continue
		}
		stepFound = true
		if step.Operation != r.Operation || step.ParametersHash != r.ParametersHash {
			return fmt.Errorf("%w: plan step %q does not match the request", ErrPlanContentMismatch, r.StepID)
		}
	}
	if !stepFound {
		return fmt.Errorf("%w: the plan does not contain step %q", ErrPlanContentMismatch, r.StepID)
	}
	nodeFound := false
	targetFound := false
	for _, scope := range r.Plan.Targets {
		switch contract.ScopeType(scope.Type) {
		case contract.ScopeTypeNode:
			if scope.ID != r.NodeID {
				return fmt.Errorf("%w: the plan names a different node", ErrPlanContentMismatch)
			}
			nodeFound = true
		case contract.ScopeTypeResource:
			if scope.ID == r.Target.ResourceID {
				targetFound = true
			}
		default:
			return fmt.Errorf("%w: the plan declares an unsupported target scope", ErrPlanContentMismatch)
		}
	}
	if !nodeFound || !targetFound {
		return fmt.Errorf("%w: the plan does not cover this node and target", ErrPlanContentMismatch)
	}
	return nil
}

// ConfirmationExpiresAtTime returns the parsed write-confirmation expiry, or zero when invalid.
func (r Request) ConfirmationExpiresAtTime() time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, r.ConfirmationExpiresAt)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// VerifyConfirmationBinding recomputes the canonical single-use write permit binding.
//
// The helper cannot verify the Control Plane's signature on the permit; it can prove that the
// permit the Agent presented is bound to exactly this task, attempt, step, fixed sub-operation,
// operation, parameter hash, plan digests and resource set, so a permit cannot be replayed for a
// different invocation.
func (r Request) VerifyConfirmationBinding() error {
	if r.Operation == DescribeOperation {
		return nil
	}
	if len(r.ResourceIDs) != 1 || r.ResourceIDs[0] != r.Target.ResourceID {
		return fmt.Errorf("%w: the confirmation resource set does not describe this target", ErrConfirmationMismatch)
	}
	expected, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID:            r.TaskID,
		Attempt:           r.Attempt,
		StepID:            r.StepID,
		SubOperation:      r.SubOperation,
		AgentID:           r.AgentID,
		Operation:         r.Operation,
		ParametersHash:    r.ParametersHash,
		PlanFingerprint:   r.PlanFingerprint,
		PlanBindingDigest: r.Plan.PlanBindingDigest,
		ResourceIDs:       append([]string(nil), r.ResourceIDs...),
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfirmationMismatch, err)
	}
	if expected != r.ConfirmationBindingDigest {
		return fmt.Errorf("%w: the confirmation binds %s, the request presented %s",
			ErrConfirmationMismatch, expected, r.ConfirmationBindingDigest)
	}
	return nil
}

// VerifyPlanBinding recomputes the approved plan binding from the declared plan content.
//
// This is what makes the binding a proof rather than a format: the helper rebuilds the same
// canonical plan the Control Plane froze — deriving the step parameter names, each step's
// reversibility and the approval requirement from the content, and substituting the published
// impact digest for the snapshot body it does not hold — and compares the result with the signed
// binding digest. A disagreement is a refusal, and the caller learns a stable reason code instead
// of executing against a plan nobody approved.
func (r Request) VerifyPlanBinding() error {
	if r.Operation == DescribeOperation {
		return nil
	}
	canonical, err := r.Plan.BindingDigest()
	if err != nil {
		return err
	}
	if canonical != r.Plan.PlanBindingDigest {
		return fmt.Errorf("%w: the plan content binds to %s, the task published %s",
			ErrPlanFingerprintMismatch, canonical, r.Plan.PlanBindingDigest)
	}
	return nil
}

// Plan is the approved plan projection a helper request is bound to.
//
// It is deliberately the content the fingerprint covers, minus the values the Control Plane
// hashed away: the helper derives those again from the same domain functions instead of trusting
// the caller. It is carried inside the signed document, so a tampered projection changes the
// signature and a tampered fingerprint fails the recomputation.
type Plan struct {
	TaskType string      `json:"task_type"`
	Risk     string      `json:"risk"`
	Targets  []PlanScope `json:"targets"`
	Steps    []PlanStep  `json:"steps"`
	// ImpactDigest is the content digest of the frozen impact snapshot the approval covered. The
	// snapshot body never travels: the digest is what binds the analysis (Issue #52).
	ImpactDigest string `json:"impact_digest"`
	// ImpactGraphVersion and ImpactCapturedAt are provenance context for the audit record. They are
	// signed with everything else but are not part of any plan digest.
	ImpactGraphVersion string `json:"impact_graph_version"`
	ImpactCapturedAt   string `json:"impact_captured_at"`
	// PlanBindingDigest is domain.PlanBindingDigest of the approved plan: the content above with the
	// impact snapshot represented by ImpactDigest. The helper recomputes it.
	PlanBindingDigest string `json:"plan_binding_digest"`
}

// PlanScope is one plan target.
type PlanScope struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// PlanStep is one approved step without the values the Control Plane hashed away.
type PlanStep struct {
	StepID         string   `json:"step_id"`
	Operation      string   `json:"operation"`
	DependsOn      []string `json:"depends_on,omitempty"`
	FailurePolicy  string   `json:"failure_policy"`
	ParametersHash string   `json:"parameters_hash"`
}

// Empty reports whether the projection carries nothing.
func (p Plan) Empty() bool {
	return p.TaskType == "" && p.Risk == "" && len(p.Targets) == 0 && len(p.Steps) == 0 &&
		p.ImpactDigest == "" && p.PlanBindingDigest == ""
}

// BindingDigest rebuilds the canonical plan and returns its binding digest.
//
// The derivation mirrors the plan service exactly: the target scopes are the declared ones, each
// step's declared parameter names come from the operation catalogue, its reversibility comes from
// the shared classifier, the approval requirement is derived from the checked risk, and the impact
// snapshot is represented by the published impact digest the projection carries. The risk is
// checked against the floor the content alone justifies: a frozen analysis can only raise it,
// never lower it, so a raise is accepted as part of the binding while a claim below the floor is
// refused.
func (p Plan) BindingDigest() (string, error) {
	if p.TaskType == "" {
		return "", fmt.Errorf("%w: the plan has no task type", ErrPlanContentMismatch)
	}
	if _, ok := OperationFor(p.TaskType); !ok {
		return "", fmt.Errorf("%w: the plan task type is not a catalogue operation", ErrPlanContentMismatch)
	}
	if len(p.Targets) == 0 || len(p.Steps) == 0 {
		return "", fmt.Errorf("%w: the plan has no targets or no steps", ErrPlanContentMismatch)
	}
	// Fail-closed: every field the fingerprint covers must be present. A missing value is never
	// filled in from a default, because a default is exactly how an approval would end up covering
	// content the Control Plane never fingerprinted.
	if p.Risk == "" {
		return "", fmt.Errorf("%w: the plan carries no risk classification", ErrPlanContentMismatch)
	}
	if p.ImpactDigest == "" {
		return "", fmt.Errorf("%w: the plan carries no impact digest", ErrPlanContentMismatch)
	}
	targets := make([]domain.ResourceScope, 0, len(p.Targets))
	for _, scope := range p.Targets {
		if scope.Type == "" || scope.ID == "" {
			return "", fmt.Errorf("%w: the plan carries an empty target scope", ErrPlanContentMismatch)
		}
		targets = append(targets, domain.ResourceScope{
			Type: contract.ScopeType(scope.Type),
			ID:   scope.ID,
		})
	}
	operations := make([]string, 0, len(p.Steps))
	steps := make([]domain.PlanStep, 0, len(p.Steps))
	for _, step := range p.Steps {
		operation, ok := OperationFor(step.Operation)
		if !ok {
			return "", fmt.Errorf("%w: plan step %q names an operation outside the catalogue",
				ErrPlanContentMismatch, step.StepID)
		}
		if step.StepID == "" || step.ParametersHash == "" || step.FailurePolicy == "" {
			return "", fmt.Errorf("%w: a plan step is missing its identity, parameter hash or failure policy",
				ErrPlanContentMismatch)
		}
		_, reversible, err := domain.ClassifyOperation(step.Operation)
		if err != nil {
			return "", fmt.Errorf("%w: plan step %q: %w", ErrPlanContentMismatch, step.StepID, err)
		}
		names := make([]string, 0, len(operation.Parameters))
		for _, parameter := range operation.Parameters {
			names = append(names, parameter.Name)
		}
		sort.Strings(names)
		steps = append(steps, domain.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			FailurePolicy:  domain.TaskStepFailurePolicy(step.FailurePolicy),
			ParametersHash: step.ParametersHash,
			ParameterNames: names,
			Reversible:     reversible,
		})
		operations = append(operations, step.Operation)
	}
	// The risk is checked against the floor the operations and targets alone justify: a frozen
	// impact snapshot can only raise it (a partial analysis or a large direct set), never lower it,
	// so a claim below the floor is a refusal while a raise is accepted as part of the binding.
	if _, err := contract.ParseRiskLevel(p.Risk); err != nil {
		return "", fmt.Errorf("%w: the plan claims an undeclared risk %q", ErrPlanContentMismatch, p.Risk)
	}
	floor, err := domain.AssessRisk(operations, targets, domain.ImpactSnapshot{
		DirectlyChanged:      []domain.ImpactedResource{},
		IndirectlyAffected:   []domain.ImpactedResource{},
		BlockedRelationships: []domain.ResourceRelationship{},
	})
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrPlanContentMismatch, err)
	}
	if riskRank(contract.RiskLevel(p.Risk)) < riskRank(floor.Risk) {
		return "", fmt.Errorf("%w: the plan claims risk %q but its content justifies at least %q",
			ErrPlanContentMismatch, p.Risk, floor.Risk)
	}
	plan := &domain.Plan{
		TaskType:         p.TaskType,
		Risk:             contract.RiskLevel(p.Risk),
		RequiresApproval: contract.RiskLevel(p.Risk) != contract.RiskLevelLow,
		DryRunOnly:       false,
		Targets:          targets,
		Steps:            steps,
	}
	binding, err := domain.PlanBindingDigestFor(plan, p.ImpactDigest)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrPlanContentMismatch, err)
	}
	return binding, nil
}

// riskRank orders the declared risk levels so a claim can be compared with its floor.
func riskRank(level contract.RiskLevel) int {
	switch level {
	case contract.RiskLevelLow:
		return 0
	case contract.RiskLevelMedium:
		return 1
	case contract.RiskLevelHigh:
		return 2
	case contract.RiskLevelCritical:
		return 3
	default:
		return -1
	}
}

// validateTarget validates the concrete identifier and the approved identity shape.
func validateTarget(target Target) error {
	switch target.Kind {
	case TargetKindContainer:
		if !validContainerID(target.ID) {
			return fmt.Errorf("%w: the container id is not a plain Engine identifier", ErrTargetInvalid)
		}
	case TargetKindSystemdUnit:
		if !validUnitName(target.ID) {
			return fmt.Errorf("%w: the unit name is not a declared service or timer name", ErrTargetInvalid)
		}
	default:
		return fmt.Errorf("%w: %q", ErrTargetInvalid, target.Kind)
	}
	if !uuidPattern.MatchString(target.ResourceID) {
		return fmt.Errorf("%w: the resource id is not a stable Resource identity", ErrTargetInvalid)
	}
	return nil
}

// uuidPattern matches the lower-case UUID presentation the resource identity uses.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// validContainerID reports whether the daemon identifier is a plain identifier.
//
// The same rules the fixed Engine adapter applies: it becomes a path segment, so it must not
// be able to leave it.
func validContainerID(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > MaxIdentifierLength || trimmed != value {
		return false
	}
	if strings.HasPrefix(trimmed, "-") || strings.Contains(trimmed, "/") ||
		strings.Contains(trimmed, "\\") || strings.Contains(trimmed, "..") {
		return false
	}
	if trimmed != path.Clean(trimmed) || trimmed != path.Base(trimmed) {
		return false
	}
	for _, char := range trimmed {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case char == '.', char == '_', char == '-', char == ':':
		default:
			return false
		}
	}
	return true
}

// validUnitName reports whether the name is a plain service or timer unit.
//
// The rules the fixed systemd adapter applies: no option-looking prefix, no path separator,
// no shell metacharacter and an inventory suffix. A name that fails here never reaches
// systemctl.
func validUnitName(value string) bool {
	if value == "" || len(value) > MaxTargetLength || strings.TrimSpace(value) != value {
		return false
	}
	if strings.HasPrefix(value, "-") || strings.Contains(value, "/") ||
		strings.Contains(value, "\\") || strings.Contains(value, "..") {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case char == '.', char == '_', char == '@', char == '-', char == ':':
		default:
			return false
		}
	}
	return strings.HasSuffix(value, ".service") || strings.HasSuffix(value, ".timer")
}

// validateIdentifier checks a required bounded identifier.
func validateIdentifier(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(value) > MaxIdentifierLength {
		return fmt.Errorf("%s exceeds %d characters", field, MaxIdentifierLength)
	}
	return validateIdentifierChars(field, value)
}

// validateOptionalIdentifier checks an identifier that may be absent.
func validateOptionalIdentifier(field, value string) error {
	if value == "" {
		return nil
	}
	return validateIdentifier(field, value)
}

// validateIdentifierChars restricts identifiers to the language-neutral id alphabet.
func validateIdentifierChars(field, value string) error {
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case char == '-', char == '_', char == '.', char == ':':
		default:
			return fmt.Errorf("%s contains an unsupported character", field)
		}
	}
	return nil
}

// Response statuses. They are stable machine values and drive the Agent-side error mapping.
const (
	// StatusOK reports that the operation was executed.
	StatusOK = "ok"
	// StatusDenied reports a refusal before any host call: nothing changed.
	StatusDenied = "denied"
	// StatusFailed reports a definite host failure.
	StatusFailed = "failed"
	// StatusUncertain reports that the outcome cannot be known: the side effect may have
	// landed. The caller must report an unknown outcome, never retry.
	StatusUncertain = "uncertain"
)

// Response is one helper answer.
type Response struct {
	Version   int    `json:"version"`
	RequestID string `json:"request_id"`
	// Status is one of the declared statuses.
	Status string `json:"status"`
	// ReasonCode is a stable machine value, never localized and never raw host output.
	ReasonCode string `json:"reason_code,omitempty"`
	// Detail is a bounded, sanitized diagnostic. It never contains command output, a secret
	// or an unbounded external string.
	Detail string `json:"detail,omitempty"`
	// AuditID names the helper journal record for this request.
	AuditID string `json:"audit_id,omitempty"`
	// DurationMillis is the wall time spent on the operation.
	DurationMillis int64 `json:"duration_ms"`
	// Capabilities is set by the describe handshake only.
	Capabilities []Capability `json:"capabilities,omitempty"`
	// ProtocolVersion is the helper's protocol version, set by the describe handshake.
	ProtocolVersion int `json:"protocol_version,omitempty"`
	// HelperVersion is the helper build identifier, set by the describe handshake.
	HelperVersion string `json:"helper_version,omitempty"`
	// Dropin is the bounded apply result for the drop-in operation.
	Dropin *DropinResult `json:"dropin,omitempty"`
}

// Reason codes reported by a helper. They are stable machine values.
const (
	// ReasonMalformed reports a request that does not decode or validate.
	ReasonMalformed = "malformed_request"
	// ReasonProtocolVersion reports an unsupported protocol version.
	ReasonProtocolVersion = "protocol_version_unsupported"
	// ReasonUnauthorizedCaller reports a peer uid/gid outside the helper's allowlist.
	ReasonUnauthorizedCaller = "unauthorized_caller"
	// ReasonUnknownAgent reports an agent id, node id or key fingerprint the helper does not
	// trust.
	ReasonUnknownAgent = "unknown_agent"
	// ReasonSignatureInvalid reports a signature that does not verify.
	ReasonSignatureInvalid = "signature_invalid"
	// ReasonAuthorizationExpired reports a window that is over, not started, or too long.
	ReasonAuthorizationExpired = "authorization_expired"
	// ReasonNonceReplayed reports a nonce the helper has already accepted.
	ReasonNonceReplayed = "nonce_replayed"
	// ReasonOperationNotAllowed reports an operation outside the helper's catalogue.
	ReasonOperationNotAllowed = "operation_not_allowed"
	// ReasonTargetNotAllowed reports a target outside the helper's allowlist.
	ReasonTargetNotAllowed = "target_not_allowed"
	// ReasonTargetProtected reports a target on the built-in or configured denylist.
	ReasonTargetProtected = "target_protected"
	// ReasonTargetInvalid reports a syntactically unusable target.
	ReasonTargetInvalid = "target_invalid"
	// ReasonTargetNotFound reports a target the host does not currently report.
	ReasonTargetNotFound = "target_not_found"
	// ReasonBindingMismatch reports a resource id that its target does not derive, or a plan
	// or parameter binding that disagrees with the request.
	ReasonBindingMismatch = "binding_mismatch"
	// ReasonParameterMismatch reports a parameter digest over something other than the schema.
	ReasonParameterMismatch = "parameter_mismatch"
	// ReasonPlanFingerprintInvalid reports a missing or malformed plan fingerprint.
	ReasonPlanFingerprintInvalid = "plan_fingerprint_invalid"
	// ReasonPlanFingerprintMismatch reports a fingerprint recomputation that disagrees.
	ReasonPlanFingerprintMismatch = "plan_fingerprint_mismatch"
	// ReasonPlanContentMismatch reports a plan projection that cannot describe the request.
	ReasonPlanContentMismatch = "plan_content_mismatch"
	// ReasonAuditUnavailable reports that the helper could not record the attempt, so it
	// refused to execute it.
	ReasonAuditUnavailable = "audit_unavailable"
	// ReasonTrustUnavailable reports that the helper could not read its pinned key store.
	ReasonTrustUnavailable = "trust_unavailable"
	// ReasonBusy reports that the helper is at its concurrency bound.
	ReasonBusy = "helper_busy"
	// ReasonCapabilityUnavailable reports that the host adapter the operation needs is not
	// configured in this helper.
	ReasonCapabilityUnavailable = "capability_unavailable"
	// ReasonPermissionDenied reports a host refusal of the helper's own account.
	ReasonPermissionDenied = "permission_denied"
	// ReasonExecutionFailed reports a definite host failure.
	ReasonExecutionFailed = "execution_failed"
	// ReasonDropinRolledBack reports a drop-in apply that failed after the first write and was
	// restored to its previous version. It is a definite failure, not an unknown outcome.
	ReasonDropinRolledBack = "dropin_rolled_back"
	// ReasonTimeout reports that the operation exceeded its deadline. The side effect may have
	// landed, so the caller must treat it as unknown.
	ReasonTimeout = "timeout"
	// ReasonConfirmationInvalid reports a missing or malformed write confirmation.
	ReasonConfirmationInvalid = "confirmation_invalid"
	// ReasonConfirmationExpired reports a write confirmation that does not cover now.
	ReasonConfirmationExpired = "confirmation_expired"
	// ReasonConfirmationMismatch reports a confirmation that does not bind this exact invocation.
	ReasonConfirmationMismatch = "confirmation_mismatch"
	// ReasonConfirmationReplayed reports a confirmation that was already consumed.
	ReasonConfirmationReplayed = "confirmation_replayed"
	// ReasonOutputTooLarge reports a host result the helper refused to accept as complete.
	ReasonOutputTooLarge = "output_too_large"
	// ReasonInternalError reports an unexpected helper failure.
	ReasonInternalError = "internal_error"
)

// Helper-local errors. They are mapped onto reason codes by the server.
var (
	// ErrUnsupportedVersion reports a protocol version this build cannot speak.
	ErrUnsupportedVersion = errors.New("helper protocol version is not supported")
	// ErrTargetInvalid reports an unusable target.
	ErrTargetInvalid = errors.New("helper target is not usable")
	// ErrOperationNotAllowed reports an operation outside the helper's catalogue.
	ErrOperationNotAllowed = errors.New("helper operation is not in the catalogue")
	// ErrTargetNotFound reports a target the host does not report.
	ErrTargetNotFound = errors.New("helper target was not found on this host")
	// ErrTargetNotAllowed reports a target outside the allowlist.
	ErrTargetNotAllowed = errors.New("helper target is outside the configured allowlist")
	// ErrTargetProtected reports a target on the denylist.
	ErrTargetProtected = errors.New("helper target is protected and is never mutated")
	// ErrParameterMismatch reports a parameter digest over something other than the schema.
	ErrParameterMismatch = errors.New("helper parameter digest does not match the declared schema")
	// ErrPlanFingerprintInvalid reports a missing or malformed plan fingerprint.
	ErrPlanFingerprintInvalid = errors.New("helper plan fingerprint is not a canonical digest")
	// ErrPlanFingerprintMismatch reports a fingerprint that does not match the plan content.
	ErrPlanFingerprintMismatch = errors.New("helper plan fingerprint does not cover the declared plan content")
	// ErrPlanContentMismatch reports a plan projection that cannot describe the request.
	ErrPlanContentMismatch = errors.New("helper plan projection does not describe the request")
	// ErrAuthorizationExpired reports a validity window that does not cover now.
	ErrAuthorizationExpired = errors.New("helper authorization is not valid now")
	// ErrNonceReplayed reports a nonce that was already accepted.
	ErrNonceReplayed = errors.New("helper request nonce was already used")
	// ErrConfirmationInvalid reports a malformed write confirmation.
	ErrConfirmationInvalid = errors.New("helper write confirmation is malformed")
	// ErrConfirmationExpired reports a write confirmation that does not cover now.
	ErrConfirmationExpired = errors.New("helper write confirmation has expired")
	// ErrConfirmationMismatch reports a confirmation bound to a different invocation.
	ErrConfirmationMismatch = errors.New("helper write confirmation does not bind this request")
	// ErrConfirmationReplayed reports a write confirmation already consumed.
	ErrConfirmationReplayed = errors.New("helper write confirmation was already consumed")
	// ErrCapabilityUnavailable reports a host adapter this helper does not have.
	ErrCapabilityUnavailable = errors.New("helper capability is not available on this host")
	// ErrBusy reports that the helper is at its concurrency bound.
	ErrBusy = errors.New("helper is busy")
	// ErrAuditUnavailable reports that the attempt could not be recorded.
	ErrAuditUnavailable = errors.New("helper audit journal is not writable")
	// ErrTrustUnavailable reports that the pinned key store could not be read.
	ErrTrustUnavailable = errors.New("helper pinned key store is not readable")
)

// ReasonFor maps an error onto its stable reason code.
//
// An unrecognized error is an internal failure, never a denial: a bug must not be reported as
// a policy decision an operator would then try to "fix" by widening a rule.
func ReasonFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrUnsupportedVersion):
		return ReasonProtocolVersion
	case errors.Is(err, ErrTargetInvalid):
		return ReasonTargetInvalid
	case errors.Is(err, ErrOperationNotAllowed):
		return ReasonOperationNotAllowed
	case errors.Is(err, ErrTargetNotFound):
		return ReasonTargetNotFound
	case errors.Is(err, ErrTargetNotAllowed):
		return ReasonTargetNotAllowed
	case errors.Is(err, ErrTargetProtected):
		return ReasonTargetProtected
	case errors.Is(err, ErrParameterMismatch):
		return ReasonParameterMismatch
	case errors.Is(err, ErrPlanFingerprintInvalid):
		return ReasonPlanFingerprintInvalid
	case errors.Is(err, ErrPlanFingerprintMismatch):
		return ReasonPlanFingerprintMismatch
	case errors.Is(err, ErrPlanContentMismatch):
		return ReasonPlanContentMismatch
	case errors.Is(err, ErrAuthorizationExpired):
		return ReasonAuthorizationExpired
	case errors.Is(err, ErrNonceReplayed):
		return ReasonNonceReplayed
	case errors.Is(err, ErrConfirmationInvalid):
		return ReasonConfirmationInvalid
	case errors.Is(err, ErrConfirmationExpired):
		return ReasonConfirmationExpired
	case errors.Is(err, ErrConfirmationMismatch):
		return ReasonConfirmationMismatch
	case errors.Is(err, ErrConfirmationReplayed):
		return ReasonConfirmationReplayed
	case errors.Is(err, ErrCapabilityUnavailable):
		return ReasonCapabilityUnavailable
	case errors.Is(err, ErrBusy):
		return ReasonBusy
	case errors.Is(err, ErrAuditUnavailable):
		return ReasonAuditUnavailable
	case errors.Is(err, ErrTrustUnavailable):
		return ReasonTrustUnavailable
	default:
		return ReasonInternalError
	}
}

// DecodeStrict decodes one JSON document and refuses unknown fields and trailing data.
//
// It lives here, beside the type it guards, so both sides decode the same way: an unknown
// field is an error rather than something silently ignored, which is what keeps "a request
// cannot carry a command" true even for hand-written JSON.
func DecodeStrict(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err == nil {
		return errors.New("the document carries trailing data")
	}
	return nil
}

// BoundedDetail renders a bounded single-line diagnostic.
//
// The input may be host output, which is untrusted data. It is flattened and truncated so it
// can never become a multi-line log injection or an unbounded journal record.
func BoundedDetail(value string) string {
	text := strings.Join(strings.Fields(value), " ")
	if len(text) > MaxDetailBytes {
		text = text[:MaxDetailBytes]
	}
	return text
}

// Digest returns the sha256-prefixed digest of one request's canonical bytes.
//
// It is used for audit correlation: the journal records what was signed without storing the
// signature itself.
func Digest(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}
