package identity

import (
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
)

// Purpose-specific signing.
//
// ML-DSA-65 signs the same private key material for several FleetOps documents. A context
// string is part of the signature domain, so a checkpoint signature cannot be replayed as a
// signed Agent authorization or vice versa. Issue #33 adds the audit-checkpoint purpose here
// instead of implementing another primitive in the feature package.

// SigningContextAuthorization is the ML-DSA context for a signed Agent authorization.
const SigningContextAuthorization = "fleetops-signed-authorization-v1"

// SigningContextAuditCheckpoint is the ML-DSA context for an audit chain checkpoint.
const SigningContextAuditCheckpoint = "fleetops-audit-checkpoint-v1"

var (
	// ErrInvalidPurpose reports an empty or oversized signature purpose.
	ErrInvalidPurpose = errors.New("invalid signature purpose")
)

// SignPurpose signs message with a caller-supplied domain-separation context.
func (k KeyPair) SignPurpose(message []byte, purpose string) ([]byte, error) {
	if err := validatePurpose(purpose); err != nil {
		return nil, err
	}
	if k.private == nil {
		return nil, ErrInvalidPrivateKey
	}
	signature, err := k.private.Sign(rand.Reader, message, &mldsa.Options{Context: purpose})
	if err != nil {
		return nil, fmt.Errorf("sign with ml-dsa-65: %w", err)
	}
	return signature, nil
}

// VerifyPurpose verifies an ML-DSA-65 signature with a caller-supplied context.
func VerifyPurpose(publicKey, message, signature []byte, purpose string) error {
	if err := validatePurpose(purpose); err != nil {
		return err
	}
	public, err := (MLDSA65Provider{}).ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	parsed, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	if err := mldsa.Verify(parsed, message, signature, &mldsa.Options{Context: purpose}); err != nil {
		return fmt.Errorf("verify ML-DSA-65 signature: %w", err)
	}
	return nil
}

func validatePurpose(purpose string) error {
	if purpose == "" || len(purpose) > 255 {
		return fmt.Errorf("%w: ML-DSA-65 context must be 1 to 255 bytes", ErrInvalidPurpose)
	}
	return nil
}

// PurposeSigner adapts a KeyPair to the audit checkpoint Signer interface.
//
// The purpose is part of the value, so a caller cannot accidentally sign a checkpoint with
// the authorization context.
type PurposeSigner struct {
	Key     KeyPair
	Purpose string
}

// Sign signs one message with the configured purpose.
func (s PurposeSigner) Sign(message []byte) ([]byte, error) {
	return s.Key.SignPurpose(message, s.Purpose)
}

// KeyID returns the non-secret public-key fingerprint.
func (s PurposeSigner) KeyID() string { return s.Key.Fingerprint }

// Algorithm returns the signing algorithm.
func (s PurposeSigner) Algorithm() string { return string(s.Key.Algorithm) }

// PublicKey returns a copy of the public-key encoding.
func (s PurposeSigner) PublicKey() []byte { return append([]byte(nil), s.Key.PublicKey...) }

// PurposeVerifier adapts ML-DSA-65 purpose verification to the audit Verifier interface.
//
// KeyID pins verification to one trusted key. An empty KeyID means "trust the public key
// carried by the document", which is useful for a purely offline self-consistency check but
// does not establish who signed it. The control plane always pins the configured checkpoint
// key, so a checkpoint re-signed by a different key fails closed.
type PurposeVerifier struct {
	Purpose string
	KeyID   string
}

// Verify verifies one message with the configured purpose and optional pinned key.
func (v PurposeVerifier) Verify(message, signature, publicKey []byte) error {
	if v.KeyID != "" {
		fingerprint, err := FingerprintBytes(publicKey)
		if err != nil {
			return err
		}
		if fingerprint != v.KeyID {
			return fmt.Errorf("%w: checkpoint key is not the trusted key", ErrInvalidPublicKey)
		}
	}
	return VerifyPurpose(publicKey, message, signature, v.Purpose)
}
