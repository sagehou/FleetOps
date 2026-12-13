package identity

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// MaxAuthorizationValidity bounds a signed authorization.
//
// A short window is a security property, not a tuning knob: revocation is immediate,
// but a signature that was valid for a day would let a stolen message outlive a
// permission change. #30 may tighten this value; it must not widen it without an ADR.
const MaxAuthorizationValidity = 5 * time.Minute

// MaxClockSkew is the tolerated difference between the signer's and verifier's clock.
const MaxClockSkew = 30 * time.Second

// RotationProofMaxAge bounds how old the signed instant of a key-rotation proof may be.
const RotationProofMaxAge = 5 * time.Minute

// rotationSigningContext separates a rotation proof from an operation authorization. A
// signature made for one purpose must not verify for the other even if the bytes happen to be
// identical.
const rotationSigningContext = "fleetops-key-rotation-v1"

// SignedAuthorization binds one Agent operation to its exact target and parameters.
//
// The fields are deliberately explicit and JSON names are stable: the Control Plane
// verifier consumes the same document for every operation, and a field that is not
// understood causes rejection rather than being ignored.
//
// The signature is not part of the signed document. It is carried beside it so the
// canonical bytes can be produced without a circular encoding.
type SignedAuthorization struct {
	AgentID string `json:"agent_id"`
	NodeID  string `json:"node_id"`
	// Target is the stable resource identifier the operation acts on.
	Target string `json:"target"`
	// Operation is a fixed typed operation name, never a shell command.
	Operation string `json:"operation"`
	// ParametersHash is a SHA-256 over the canonical operation parameters.
	ParametersHash string `json:"parameters_hash"`
	// PlanFingerprint binds the request to the approved immutable plan.
	PlanFingerprint string `json:"plan_fingerprint"`
	IssuedAt        string `json:"issued_at"`
	NotBefore       string `json:"not_before"`
	ExpiresAt       string `json:"expires_at"`
	Nonce           string `json:"nonce"`
	// KeyFingerprint names the public key that must verify this authorization. It is optional
	// for documents signed before #30; when present, a verifier must not fall back to another
	// key in the identity's history.
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
}

// AuthorizationSigner signs one authorization with the Agent identity key.
type AuthorizationSigner interface {
	SignAuthorization(authorization SignedAuthorization) ([]byte, error)
	KeyAlgorithm() contract.AgentKeyAlgorithm
	PublicKey() []byte
	Fingerprint() string
}

// AuthorizationVerifier verifies a signature against public identity metadata.
type AuthorizationVerifier interface {
	VerifyAuthorization(authorization SignedAuthorization, signature, publicKey []byte) error
}

// Signer adapts a KeyPair to AuthorizationSigner.
type Signer struct{ Key KeyPair }

// SignAuthorization signs the canonical authorization document at the system clock.
func (s Signer) SignAuthorization(authorization SignedAuthorization) ([]byte, error) {
	return s.SignAuthorizationAt(authorization, time.Now().UTC())
}

// SignAuthorizationAt signs the canonical authorization document at an explicit instant.
func (s Signer) SignAuthorizationAt(authorization SignedAuthorization, now time.Time) ([]byte, error) {
	if err := authorization.Validate(now); err != nil {
		return nil, err
	}
	canonical, err := authorization.Canonical()
	if err != nil {
		return nil, err
	}
	return s.Key.Sign(canonical)
}

// KeyAlgorithm returns the signing algorithm.
func (s Signer) KeyAlgorithm() contract.AgentKeyAlgorithm { return s.Key.Algorithm }

// PublicKey returns the public key encoding.
func (s Signer) PublicKey() []byte { return append([]byte(nil), s.Key.PublicKey...) }

// Fingerprint returns the non-secret key fingerprint.
func (s Signer) Fingerprint() string { return s.Key.Fingerprint }

// MLDSA65Verifier verifies signed authorizations with ML-DSA-65.
type MLDSA65Verifier struct{}

// VerifyAuthorization verifies the signature and the validity window at the system clock.
func (v MLDSA65Verifier) VerifyAuthorization(authorization SignedAuthorization, signature, publicKey []byte) error {
	return v.VerifyAuthorizationAt(authorization, signature, publicKey, time.Now().UTC())
}

// VerifyAuthorizationAt verifies the signature and validity window at an explicit instant.
//
// The Control Plane passes its injected clock so a test can prove expiry and rotation overlap
// without sleeping, and so every check in one request uses the same instant.
func (MLDSA65Verifier) VerifyAuthorizationAt(authorization SignedAuthorization, signature, publicKey []byte, now time.Time) error {
	if err := authorization.Validate(now); err != nil {
		return err
	}
	canonical, err := authorization.Canonical()
	if err != nil {
		return err
	}
	if err := Verify(publicKey, canonical, signature); err != nil {
		return fmt.Errorf("verify signed authorization: %w", err)
	}
	return nil
}

// Canonical returns the deterministic bytes covered by the signature.
func (a SignedAuthorization) Canonical() ([]byte, error) {
	// encoding/json emits struct fields in declaration order and does not escape HTML by
	// default when using Marshal. Every field is a string, so there is no map ordering or
	// float formatting to make the bytes platform-dependent.
	raw, err := json.Marshal(struct {
		AgentID         string `json:"agent_id"`
		NodeID          string `json:"node_id"`
		Target          string `json:"target"`
		Operation       string `json:"operation"`
		ParametersHash  string `json:"parameters_hash"`
		PlanFingerprint string `json:"plan_fingerprint"`
		IssuedAt        string `json:"issued_at"`
		NotBefore       string `json:"not_before"`
		ExpiresAt       string `json:"expires_at"`
		Nonce           string `json:"nonce"`
		KeyFingerprint  string `json:"key_fingerprint,omitempty"`
	}{
		AgentID:         a.AgentID,
		NodeID:          a.NodeID,
		Target:          a.Target,
		Operation:       a.Operation,
		ParametersHash:  a.ParametersHash,
		PlanFingerprint: a.PlanFingerprint,
		IssuedAt:        a.IssuedAt,
		NotBefore:       a.NotBefore,
		ExpiresAt:       a.ExpiresAt,
		Nonce:           a.Nonce,
		KeyFingerprint:  a.KeyFingerprint,
	})
	if err != nil {
		return nil, fmt.Errorf("encode signed authorization: %w", err)
	}
	return raw, nil
}

// Validate checks the required bindings and the validity window.
func (a SignedAuthorization) Validate(now time.Time) error {
	if a.AgentID == "" || a.NodeID == "" {
		return errors.New("signed authorization requires agent_id and node_id")
	}
	if a.Target == "" || a.Operation == "" {
		return errors.New("signed authorization requires target and operation")
	}
	if a.ParametersHash == "" {
		return errors.New("signed authorization requires parameters_hash")
	}
	if a.Nonce == "" {
		return errors.New("signed authorization requires nonce")
	}
	if len(a.Nonce) < 16 || len(a.Nonce) > 128 {
		return errors.New("signed authorization nonce must be between 16 and 128 characters")
	}
	if len(a.KeyFingerprint) > 128 {
		return errors.New("signed authorization key fingerprint is too long")
	}
	issued, err := time.Parse(time.RFC3339Nano, a.IssuedAt)
	if err != nil {
		return fmt.Errorf("signed authorization issued_at: %w", err)
	}
	notBefore, err := time.Parse(time.RFC3339Nano, a.NotBefore)
	if err != nil {
		return fmt.Errorf("signed authorization not_before: %w", err)
	}
	expires, err := time.Parse(time.RFC3339Nano, a.ExpiresAt)
	if err != nil {
		return fmt.Errorf("signed authorization expires_at: %w", err)
	}
	if !notBefore.After(issued.Add(-MaxClockSkew)) {
		return errors.New("signed authorization not_before precedes issued_at")
	}
	if !expires.After(notBefore) {
		return errors.New("signed authorization expires_at must follow not_before")
	}
	if expires.Sub(notBefore) > MaxAuthorizationValidity {
		return fmt.Errorf("signed authorization validity %s exceeds %s", expires.Sub(notBefore), MaxAuthorizationValidity)
	}
	if now.Before(notBefore.Add(-MaxClockSkew)) {
		return errors.New("signed authorization is not valid yet")
	}
	if now.After(expires.Add(MaxClockSkew)) {
		return errors.New("signed authorization has expired")
	}
	return nil
}

// ParametersFingerprint returns the sha256-prefixed digest of the canonical JSON encoding of
// operation parameters.
//
// encoding/json sorts map keys, so two processes that hold the same semantic parameters produce
// the same bytes. A caller that accepts a free-form object must validate its shape first; this
// helper proves binding, not authorization.
func ParametersFingerprint(parameters any) (string, error) {
	raw, err := json.Marshal(parameters)
	if err != nil {
		return "", fmt.Errorf("encode operation parameters: %w", err)
	}
	digest := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// AuthorizationExpectation is what the target operation handler knows independently: the exact
// target, typed operation, parameter digest, optional plan fingerprint and, when the handler is
// node-scoped, the node the operation must run on.
type AuthorizationExpectation struct {
	Target          string
	Operation       string
	ParametersHash  string
	PlanFingerprint string
	NodeID          string
}

// VerifyBindings proves that the signed authorization covers exactly the operation the caller
// is about to perform.
//
// The expected target, operation and parameter digest are required: a handler that does not
// know them cannot prove it is executing the authorized work. Plan fingerprint and node id are
// checked when supplied.
func (a SignedAuthorization) VerifyBindings(expected AuthorizationExpectation) error {
	if expected.Target == "" || expected.Operation == "" || expected.ParametersHash == "" {
		return errors.New("the expected target, operation and parameters hash are required")
	}
	if a.Target != expected.Target {
		return errors.New("signed authorization targets a different resource")
	}
	if a.Operation != expected.Operation {
		return errors.New("signed authorization names a different operation")
	}
	if a.ParametersHash != expected.ParametersHash {
		return errors.New("signed authorization covers different parameters")
	}
	if expected.PlanFingerprint != "" && a.PlanFingerprint != expected.PlanFingerprint {
		return errors.New("signed authorization binds a different plan fingerprint")
	}
	if expected.NodeID != "" && a.NodeID != expected.NodeID {
		return errors.New("signed authorization is bound to a different node")
	}
	return nil
}

// RotationProof is the document an Agent signs to prove possession of its current key while
// registering a new public key.
//
// The idempotency key is part of the signed document so a replay cannot be redirected to a
// different rotation request by changing only the HTTP header.
type RotationProof struct {
	AgentID               string                     `json:"agent_id"`
	NodeID                string                     `json:"node_id"`
	SupersededFingerprint string                     `json:"superseded_fingerprint"`
	NewPublicKey          string                     `json:"new_public_key"`
	NewKeyAlgorithm       contract.AgentKeyAlgorithm `json:"new_key_algorithm"`
	RequestedAt           string                     `json:"requested_at"`
	IdempotencyKey        string                     `json:"idempotency_key"`
}

// NewRotationProof builds a proof with a fresh requested_at and no signature.
func NewRotationProof(agentID, nodeID, supersededFingerprint, newPublicKey string,
	algorithm contract.AgentKeyAlgorithm, idempotencyKey string, now time.Time) RotationProof {
	return RotationProof{
		AgentID:               agentID,
		NodeID:                nodeID,
		SupersededFingerprint: supersededFingerprint,
		NewPublicKey:          newPublicKey,
		NewKeyAlgorithm:       algorithm,
		RequestedAt:           now.UTC().Format(time.RFC3339Nano),
		IdempotencyKey:        idempotencyKey,
	}
}

// Canonical returns the deterministic bytes covered by a rotation signature.
func (r RotationProof) Canonical() ([]byte, error) {
	raw, err := json.Marshal(struct {
		AgentID               string                     `json:"agent_id"`
		NodeID                string                     `json:"node_id"`
		SupersededFingerprint string                     `json:"superseded_fingerprint"`
		NewPublicKey          string                     `json:"new_public_key"`
		NewKeyAlgorithm       contract.AgentKeyAlgorithm `json:"new_key_algorithm"`
		RequestedAt           string                     `json:"requested_at"`
		IdempotencyKey        string                     `json:"idempotency_key"`
	}{
		AgentID:               r.AgentID,
		NodeID:                r.NodeID,
		SupersededFingerprint: r.SupersededFingerprint,
		NewPublicKey:          r.NewPublicKey,
		NewKeyAlgorithm:       r.NewKeyAlgorithm,
		RequestedAt:           r.RequestedAt,
		IdempotencyKey:        r.IdempotencyKey,
	})
	if err != nil {
		return nil, fmt.Errorf("encode key rotation proof: %w", err)
	}
	return raw, nil
}

// Validate checks the required bindings and freshness of a rotation proof.
func (r RotationProof) Validate(now time.Time) error {
	if r.AgentID == "" || r.NodeID == "" {
		return errors.New("rotation proof requires agent_id and node_id")
	}
	if r.SupersededFingerprint == "" {
		return errors.New("rotation proof requires the superseded fingerprint")
	}
	if r.NewPublicKey == "" {
		return errors.New("rotation proof requires the new public key")
	}
	if r.NewKeyAlgorithm != contract.AgentKeyAlgorithmMLDsaX65 {
		return errors.New("rotation proof uses an unapproved key algorithm")
	}
	if r.IdempotencyKey == "" || len(r.IdempotencyKey) > 128 {
		return errors.New("rotation proof requires a bounded idempotency key")
	}
	requestedAt, err := time.Parse(time.RFC3339Nano, r.RequestedAt)
	if err != nil {
		return fmt.Errorf("rotation proof requested_at: %w", err)
	}
	skew := now.Sub(requestedAt)
	if skew < 0 {
		skew = -skew
	}
	if skew > RotationProofMaxAge {
		return errors.New("rotation proof has expired")
	}
	return nil
}

// SignRotation signs a rotation proof with the current identity key in the rotation context.
func SignRotation(proof RotationProof, key KeyPair, now time.Time) ([]byte, error) {
	if err := proof.Validate(now); err != nil {
		return nil, err
	}
	canonical, err := proof.Canonical()
	if err != nil {
		return nil, err
	}
	return key.SignContext(rotationSigningContext, canonical)
}

// VerifyRotation verifies a rotation proof against the current public key.
func VerifyRotation(publicKey []byte, proof RotationProof, signature []byte, now time.Time) error {
	if err := proof.Validate(now); err != nil {
		return err
	}
	canonical, err := proof.Canonical()
	if err != nil {
		return err
	}
	if err := VerifyContext(rotationSigningContext, publicKey, canonical, signature); err != nil {
		return fmt.Errorf("verify key rotation proof: %w", err)
	}
	return nil
}

// NewSignedAuthorization builds a signed authorization for a not-yet-signed request.
//
// It is a helper for #30 and for tests; callers still have to sign the returned value.
func NewSignedAuthorization(agentID, nodeID, target, operation, parametersHash, planFingerprint string, now time.Time) (SignedAuthorization, error) {
	nonce, err := randomNonce()
	if err != nil {
		return SignedAuthorization{}, err
	}
	now = now.UTC()
	authorization := SignedAuthorization{
		AgentID:         agentID,
		NodeID:          nodeID,
		Target:          target,
		Operation:       operation,
		ParametersHash:  parametersHash,
		PlanFingerprint: planFingerprint,
		IssuedAt:        now.Format(time.RFC3339Nano),
		NotBefore:       now.Format(time.RFC3339Nano),
		ExpiresAt:       now.Add(MaxAuthorizationValidity).Format(time.RFC3339Nano),
		Nonce:           nonce,
	}
	if err := authorization.Validate(now); err != nil {
		return SignedAuthorization{}, err
	}
	return authorization, nil
}

// SignatureSize is the ML-DSA-65 signature size, re-exported for callers that size a
// buffer without importing the primitive package.
const SignatureSize = mldsa.MLDSA65SignatureSize
