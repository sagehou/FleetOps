// Package identity defines the Agent identity key and signed-authorization boundary.
//
// Issue #9 owns enrollment and the node-bound one-time bootstrap. Issue #30 owns the
// cryptographic key lifecycle, hybrid TLS policy and the final signed-authorization
// wire format. This package is deliberately the seam between the two:
//
//   - the default implementation uses Go's crypto/mldsa ML-DSA-65, the algorithm the
//     frozen contract names, and never implements a primitive;
//   - private key material stays on the Agent and is never sent to the Control Plane;
//   - the Control Plane receives a public key plus a non-secret fingerprint, and the
//     storage layer reserves fields for future mTLS metadata.
//
// Issue #30 extends these seams with a crash-safe local rotation, the dual-key overlap
// verifier and signed operation authorization. The enrollment payload and the API do not
// change: the contract already carries key_algorithm and public_key, and the extra fields
// are additive.
package identity

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// AlgorithmMLDSA65 is the only identity algorithm the frozen contract approves.
const AlgorithmMLDSA65 = contract.AgentKeyAlgorithmMLDsaX65

// signingContext separates an ML-DSA signature made for authorization from a signature
// made for any other purpose. Issue #33 reuses this value as SigningContextAuthorization.
const signingContext = SigningContextAuthorization

// Errors callers map to a stable validation response.
var (
	// ErrUnsupportedAlgorithm reports an algorithm the contract does not approve.
	ErrUnsupportedAlgorithm = errors.New("unsupported identity algorithm")
	// ErrInvalidPublicKey reports a malformed public key encoding.
	ErrInvalidPublicKey = errors.New("invalid public key")
	// ErrInvalidPrivateKey reports a malformed private key seed.
	ErrInvalidPrivateKey = errors.New("invalid private key")
)

// KeyPair is one local Agent identity key.
//
// Private is intentionally not exported: a caller can sign and can read the seed for
// its own local key store, but no API response can marshal the private key by accident.
type KeyPair struct {
	Algorithm   contract.AgentKeyAlgorithm
	PublicKey   []byte
	Fingerprint string

	private *mldsa.PrivateKey
}

// Provider generates and parses identity keys.
//
// It is an interface so #30 can inject a hardware-backed or sealed-key implementation
// without changing enrollment. The default implementation is MLDSA65Provider.
type Provider interface {
	Generate() (KeyPair, error)
	FromSeed(seed []byte) (KeyPair, error)
	ParsePublicKey(encoding []byte) ([]byte, error)
}

// MLDSA65Provider implements Provider with Go's maintained ML-DSA implementation.
type MLDSA65Provider struct{}

// Generate returns a fresh ML-DSA-65 key.
func (MLDSA65Provider) Generate() (KeyPair, error) {
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate ml-dsa-65 key: %w", err)
	}
	return keyPairFromPrivate(private)
}

// FromSeed reconstructs a key from its seed.
func (MLDSA65Provider) FromSeed(seed []byte) (KeyPair, error) {
	if len(seed) != mldsa.PrivateKeySize {
		return KeyPair{}, fmt.Errorf("%w: ML-DSA-65 seed is %d bytes, want %d",
			ErrInvalidPrivateKey, len(seed), mldsa.PrivateKeySize)
	}
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return KeyPair{}, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
	}
	return keyPairFromPrivate(private)
}

// ParsePublicKey validates the canonical public-key encoding and returns a copy.
func (MLDSA65Provider) ParsePublicKey(encoding []byte) ([]byte, error) {
	public, err := mldsa.NewPublicKey(mldsa.MLDSA65(), encoding)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	return public.Bytes(), nil
}

func keyPairFromPrivate(private *mldsa.PrivateKey) (KeyPair, error) {
	public := private.PublicKey().Bytes()
	fingerprint, err := FingerprintBytes(public)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		Algorithm:   AlgorithmMLDSA65,
		PublicKey:   append([]byte(nil), public...),
		Fingerprint: fingerprint,
		private:     private,
	}, nil
}

// Sign signs message with the identity key and the signed-authorization context.
func (k KeyPair) Sign(message []byte) ([]byte, error) {
	return k.SignContext(signingContext, message)
}

// SignContext signs message with an explicit domain-separation context.
//
// A signature made for one purpose must never verify for another. The package keeps one
// context for operation authorization and a separate one for key rotation, and callers use
// this method only through those purpose-specific helpers.
func (k KeyPair) SignContext(context string, message []byte) ([]byte, error) {
	if k.private == nil {
		return nil, ErrInvalidPrivateKey
	}
	signature, err := k.private.Sign(rand.Reader, message, &mldsa.Options{Context: context})
	if err != nil {
		return nil, fmt.Errorf("sign with ml-dsa-65: %w", err)
	}
	return signature, nil
}

// Seed returns the private key seed for the local key store.
//
// The caller must treat the result as secret and must not log, persist in a remote
// store or include it in an API payload.
func (k KeyPair) Seed() []byte {
	if k.private == nil {
		return nil
	}
	return append([]byte(nil), k.private.Bytes()...)
}

// PublicKeyBase64 returns the canonical base64url form sent during enrollment.
func (k KeyPair) PublicKeyBase64() string {
	return base64.RawURLEncoding.EncodeToString(k.PublicKey)
}

// FingerprintBytes returns the non-secret public-key fingerprint.
//
// SHA-256 over the canonical public-key encoding is sufficient here: the key is already
// high-entropy, so a salt adds no security and would make two servers disagree about
// the same device's fingerprint.
func FingerprintBytes(publicKey []byte) (string, error) {
	if len(publicKey) == 0 {
		return "", fmt.Errorf("%w: public key is empty", ErrInvalidPublicKey)
	}
	digest := sha256.Sum256(publicKey)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// ParsePublicKeyBase64 decodes the enrollment payload's public_key field.
//
// The encoded value is validated by the maintained ML-DSA implementation, so a client
// cannot register arbitrary bytes under the ml-dsa-65 label.
func ParsePublicKeyBase64(algorithm contract.AgentKeyAlgorithm, value string) ([]byte, string, error) {
	if algorithm != AlgorithmMLDSA65 {
		return nil, "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, algorithm)
	}
	encoding, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, "", fmt.Errorf("%w: public key is not base64url: %w", ErrInvalidPublicKey, err)
	}
	public, err := (MLDSA65Provider{}).ParsePublicKey(encoding)
	if err != nil {
		return nil, "", err
	}
	fingerprint, err := FingerprintBytes(public)
	if err != nil {
		return nil, "", err
	}
	return public, fingerprint, nil
}

// Verify verifies an ML-DSA-65 signature over message in the signed-authorization context.
func Verify(publicKey, message, signature []byte) error {
	return VerifyContext(signingContext, publicKey, message, signature)
}

// VerifyContext verifies an ML-DSA-65 signature with an explicit domain-separation context.
func VerifyContext(context string, publicKey, message, signature []byte) error {
	public, err := (MLDSA65Provider{}).ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	parsed, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	if err := mldsa.Verify(parsed, message, signature, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("verify ML-DSA-65 signature: %w", err)
	}
	return nil
}
