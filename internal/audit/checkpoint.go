package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Signer signs a checkpoint payload with a key purpose separate from Agent enrollment and TLS.
type Signer interface {
	Sign(message []byte) ([]byte, error)
	KeyID() string
	Algorithm() string
	PublicKey() []byte
}

// Verifier verifies a checkpoint signature with only public material.
//
// It is an interface because Issue #30 owns the key lifecycle and may replace ML-DSA-65 with
// a sealed-key or hardware-backed implementation. Verification never needs the private key.
type Verifier interface {
	Verify(message, signature, publicKey []byte) error
}

// CheckpointPayload is the deterministic document covered by a checkpoint signature.
//
// The duplicated sequence/event hash fields are indexes; the payload is the signed truth and
// the store rejects a row whose columns disagree with it.
type CheckpointPayload struct {
	SchemaVersion          int    `json:"schema_version"`
	CheckpointID           string `json:"checkpoint_id"`
	Sequence               int64  `json:"sequence"`
	EventHash              string `json:"event_hash"`
	PreviousCheckpointID   string `json:"previous_checkpoint_id,omitempty"`
	PreviousCheckpointHash string `json:"previous_checkpoint_hash"`
	LegacyThroughSequence  int64  `json:"legacy_through_sequence"`
	CreatedAt              string `json:"created_at"`
	SignerKeyID            string `json:"signer_key_id"`
	SignerAlgorithm        string `json:"signer_algorithm"`
}

// Checkpoint is one persisted signed statement about the chain head.
type Checkpoint struct {
	ID                     string `json:"id"`
	Sequence               int64  `json:"sequence"`
	EventHash              string `json:"event_hash"`
	PreviousCheckpointHash string `json:"previous_checkpoint_hash"`
	Payload                string `json:"payload"`
	PayloadHash            string `json:"payload_hash"`
	Signature              string `json:"signature"`
	KeyID                  string `json:"key_id"`
	Algorithm              string `json:"algorithm"`
	PublicKey              string `json:"public_key"`
	CreatedAt              string `json:"created_at"`
	LegacyThroughSequence  int64  `json:"legacy_through_sequence"`
}

// CheckpointIssue is the first checkpoint whose signature or linkage failed.
type CheckpointIssue struct {
	CheckpointID string
	Sequence     int64
	Reason       string
	Detail       string
}

// CanonicalCheckpoint returns the exact bytes a signer signs.
func CanonicalCheckpoint(payload CheckpointPayload) ([]byte, error) {
	if payload.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%w: unsupported checkpoint schema version %d", ErrInvalidRecord, payload.SchemaVersion)
	}
	if payload.CheckpointID == "" {
		return nil, fmt.Errorf("%w: checkpoint id is required", ErrInvalidRecord)
	}
	if payload.Sequence < 1 {
		return nil, fmt.Errorf("%w: checkpoint sequence must be positive", ErrInvalidRecord)
	}
	if !ValidHash(payload.EventHash) {
		return nil, fmt.Errorf("%w: checkpoint event hash is not canonical", ErrInvalidRecord)
	}
	if !ValidHash(payload.PreviousCheckpointHash) {
		return nil, fmt.Errorf("%w: previous checkpoint hash is not canonical", ErrInvalidRecord)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, payload.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: checkpoint created_at: %w", ErrInvalidRecord, err)
	}
	if payload.CreatedAt != createdAt.UTC().Format("2006-01-02T15:04:05.000000000Z07:00") {
		return nil, fmt.Errorf("%w: checkpoint created_at must use the fixed UTC layout", ErrInvalidRecord)
	}
	if payload.SignerKeyID == "" || payload.SignerAlgorithm == "" {
		return nil, fmt.Errorf("%w: checkpoint signer identity is required", ErrInvalidRecord)
	}
	return canonicalJSON(payload)
}

// BuildCheckpoint signs one checkpoint payload.
func BuildCheckpoint(payload CheckpointPayload, signer Signer) (Checkpoint, error) {
	if signer == nil {
		return Checkpoint{}, errors.New("audit checkpoint signer is required")
	}
	payload.SchemaVersion = SchemaVersion
	payload.SignerKeyID = signer.KeyID()
	payload.SignerAlgorithm = signer.Algorithm()
	canonical, err := CanonicalCheckpoint(payload)
	if err != nil {
		return Checkpoint{}, err
	}
	signature, err := signer.Sign(canonical)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("sign audit checkpoint: %w", err)
	}
	publicKey := signer.PublicKey()
	if len(publicKey) == 0 {
		return Checkpoint{}, errors.New("audit checkpoint signer has no public key")
	}
	digest := sha256.Sum256(canonical)
	return Checkpoint{
		ID:                     payload.CheckpointID,
		Sequence:               payload.Sequence,
		EventHash:              payload.EventHash,
		PreviousCheckpointHash: payload.PreviousCheckpointHash,
		Payload:                string(canonical),
		PayloadHash:            hex.EncodeToString(digest[:]),
		Signature:              base64.RawURLEncoding.EncodeToString(signature),
		KeyID:                  payload.SignerKeyID,
		Algorithm:              payload.SignerAlgorithm,
		PublicKey:              base64.RawURLEncoding.EncodeToString(publicKey),
		CreatedAt:              payload.CreatedAt,
		LegacyThroughSequence:  payload.LegacyThroughSequence,
	}, nil
}

// VerifyCheckpoint verifies the signed bytes and rejects a row whose columns disagree with
// the signed payload. Wrong keys, altered payloads and truncated signatures all fail closed.
func VerifyCheckpoint(checkpoint Checkpoint, verifier Verifier) error {
	if verifier == nil {
		return errors.New("audit checkpoint verifier is required")
	}
	if checkpoint.Payload == "" {
		return fmt.Errorf("%w: checkpoint payload is empty", ErrInvalidRecord)
	}
	digest := sha256.Sum256([]byte(checkpoint.Payload))
	if hex.EncodeToString(digest[:]) != checkpoint.PayloadHash {
		return fmt.Errorf("%w: checkpoint payload hash does not match its bytes", ErrInvalidRecord)
	}
	var payload CheckpointPayload
	if err := json.Unmarshal([]byte(checkpoint.Payload), &payload); err != nil {
		return fmt.Errorf("%w: decode checkpoint payload: %w", ErrInvalidRecord, err)
	}
	canonical, err := CanonicalCheckpoint(payload)
	if err != nil {
		return err
	}
	if string(canonical) != checkpoint.Payload {
		return fmt.Errorf("%w: checkpoint payload is not in canonical form", ErrInvalidRecord)
	}
	if payload.SchemaVersion != SchemaVersion ||
		payload.CheckpointID != checkpoint.ID ||
		payload.Sequence != checkpoint.Sequence ||
		payload.EventHash != checkpoint.EventHash ||
		payload.PreviousCheckpointHash != checkpoint.PreviousCheckpointHash ||
		payload.LegacyThroughSequence != checkpoint.LegacyThroughSequence ||
		payload.CreatedAt != checkpoint.CreatedAt ||
		payload.SignerKeyID != checkpoint.KeyID ||
		payload.SignerAlgorithm != checkpoint.Algorithm {
		return fmt.Errorf("%w: checkpoint columns do not match the signed payload", ErrInvalidRecord)
	}
	signature, err := base64.RawURLEncoding.DecodeString(checkpoint.Signature)
	if err != nil {
		return fmt.Errorf("%w: checkpoint signature is not base64url: %w", ErrInvalidRecord, err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(checkpoint.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: checkpoint public key is not base64url: %w", ErrInvalidRecord, err)
	}
	fingerprint, err := PublicKeyFingerprint(publicKey)
	if err != nil {
		return err
	}
	if fingerprint != checkpoint.KeyID {
		return fmt.Errorf("%w: checkpoint public key does not match signer key id", ErrInvalidRecord)
	}
	if err := verifier.Verify([]byte(checkpoint.Payload), signature, publicKey); err != nil {
		return fmt.Errorf("verify audit checkpoint signature: %w", err)
	}
	return nil
}

// PinnedVerifier refuses a signature made with a key other than the configured key.
//
// It is the trust boundary for checkpoint verification: checking only that the embedded
// public key matches the embedded signature proves self-consistency, not that the trusted
// audit key signed the checkpoint.
type PinnedVerifier struct {
	Verifier Verifier
	KeyID    string
}

// Verify checks the key identifier before delegating the signature check.
func (v PinnedVerifier) Verify(message, signature, publicKey []byte) error {
	if v.Verifier == nil || v.KeyID == "" {
		return errors.New("audit checkpoint verifier is not pinned")
	}
	fingerprint, err := PublicKeyFingerprint(publicKey)
	if err != nil {
		return err
	}
	if fingerprint != v.KeyID {
		return fmt.Errorf("%w: checkpoint key is not the trusted key", ErrInvalidRecord)
	}
	return v.Verifier.Verify(message, signature, publicKey)
}

// PublicKeyFingerprint is the non-secret identifier used to bind a checkpoint to a key.
func PublicKeyFingerprint(publicKey []byte) (string, error) {
	if len(publicKey) == 0 {
		return "", fmt.Errorf("%w: checkpoint public key is empty", ErrInvalidRecord)
	}
	digest := sha256.Sum256(publicKey)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// VerifyCheckpointChain verifies signatures and the checkpoint-to-checkpoint link.
//
// Checkpoints are ordered by sequence. A missing, reordered or rewritten checkpoint fails at
// the first discontinuity, so an attacker cannot drop the checkpoint that covered a deleted
// audit segment and leave the rest looking valid.
func VerifyCheckpointChain(checkpoints []Checkpoint, verifier Verifier) *CheckpointIssue {
	previousHash := GenesisHash
	previousID := ""
	for index, checkpoint := range checkpoints {
		if err := VerifyCheckpoint(checkpoint, verifier); err != nil {
			return &CheckpointIssue{
				CheckpointID: checkpoint.ID,
				Sequence:     checkpoint.Sequence,
				Reason:       ReasonCheckpoint,
				Detail:       err.Error(),
			}
		}
		if index > 0 && checkpoint.Sequence <= checkpoints[index-1].Sequence {
			return &CheckpointIssue{
				CheckpointID: checkpoint.ID,
				Sequence:     checkpoint.Sequence,
				Reason:       ReasonCheckpoint,
				Detail:       "checkpoint sequence is not strictly increasing",
			}
		}
		if checkpoint.PreviousCheckpointHash != previousHash {
			return &CheckpointIssue{
				CheckpointID: checkpoint.ID,
				Sequence:     checkpoint.Sequence,
				Reason:       ReasonCheckpoint,
				Detail:       "previous checkpoint hash does not match the prior checkpoint",
			}
		}
		var payload CheckpointPayload
		if err := json.Unmarshal([]byte(checkpoint.Payload), &payload); err != nil {
			return &CheckpointIssue{
				CheckpointID: checkpoint.ID,
				Sequence:     checkpoint.Sequence,
				Reason:       ReasonCheckpoint,
				Detail:       "checkpoint payload is not readable",
			}
		}
		if payload.PreviousCheckpointID != previousID {
			return &CheckpointIssue{
				CheckpointID: checkpoint.ID,
				Sequence:     checkpoint.Sequence,
				Reason:       ReasonCheckpoint,
				Detail:       "previous checkpoint id does not match the prior checkpoint",
			}
		}
		previousHash = checkpoint.PayloadHash
		previousID = checkpoint.ID
	}
	return nil
}
