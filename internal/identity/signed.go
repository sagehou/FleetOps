package identity

import (
	"crypto/mldsa"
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

// SignedAuthorization binds one Agent operation to its exact target and parameters.
//
// It is the forward-compatible contract for #30. The fields are deliberately explicit
// and JSON names are stable: a future ML-DSA-65 verifier can consume the same document,
// and a field that is not understood must cause rejection rather than be ignored.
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

// SignAuthorization signs the canonical authorization document.
func (s Signer) SignAuthorization(authorization SignedAuthorization) ([]byte, error) {
	if err := authorization.Validate(time.Now().UTC()); err != nil {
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

// VerifyAuthorization verifies the signature and the validity window.
func (MLDSA65Verifier) VerifyAuthorization(authorization SignedAuthorization, signature, publicKey []byte) error {
	if err := authorization.Validate(time.Now().UTC()); err != nil {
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
