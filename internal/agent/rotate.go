package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/scheduler"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
)

// CredentialRotator is the signed transport operation the Agent uses to prove possession of its
// current key and register a new one.
type CredentialRotator interface {
	RotateCredential(ctx context.Context, agentID string, body generated.CredentialRotationRequest,
		idempotencyKey string) (generated.CredentialRotationResult, error)
}

// RotationOptions configure the Agent-side automatic key rotation.
type RotationOptions struct {
	// Client is required before the rotation loop is scheduled.
	Client CredentialRotator
	// AgentID and NodeID identify the enrolled identity. They are filled by the runtime from the
	// durable identity row.
	AgentID string
	NodeID  string
	// Interval is how long an active key is used before rotation. Zero uses the Control
	// Plane's default recorded in docs/IDENTITY.md.
	Interval time.Duration
	// Overlap is the locally requested dual-key window. Zero uses identity.DefaultKeyOverlap.
	Overlap time.Duration
}

// DefaultRotationInterval mirrors the Control Plane's default. The Agent rotates before the
// server's rotation_due_at only when both agree, so the server value stays authoritative and this
// is the offline fallback.
const DefaultRotationInterval = 90 * 24 * time.Hour

// rotationJob checks the local key lifetime and performs at most one pending rotation per tick.
func (r *Runtime) rotationJob() scheduler.Job {
	return func(ctx context.Context) error {
		if r.rotation == nil || r.rotation.Client == nil {
			return nil
		}
		return r.rotateIdentity(ctx)
	}
}

// rotateIdentity resumes a pending rotation or starts one when the active key is due.
//
// The new key is written as pending before the network call. If the request fails or the process
// crashes, the next tick resubmits the same public key and idempotency key while the old key
// remains the transport key. A rotation is committed locally only after the Control Plane accepts
// it and returns the overlap deadline.
func (r *Runtime) rotateIdentity(ctx context.Context) error {
	store := identity.NewFileStore(r.dataDir)
	rotation, pending, err := store.PendingRotation()
	if err != nil {
		if errors.Is(err, identity.ErrKeyMissing) {
			return nil
		}
		return fmt.Errorf("read pending key rotation: %w", err)
	}
	if !pending {
		ring, loadErr := store.LoadRing()
		if loadErr != nil {
			if errors.Is(loadErr, identity.ErrKeyMissing) {
				return nil
			}
			return fmt.Errorf("read Agent key ring: %w", loadErr)
		}
		interval := r.rotation.Interval
		if interval <= 0 {
			interval = DefaultRotationInterval
		}
		if r.now().Before(ring.Active.CreatedAt.Add(interval)) {
			return nil
		}
		overlap := r.rotation.Overlap
		if overlap <= 0 {
			overlap = identity.DefaultKeyOverlap
		}
		rotation, err = store.BeginRotation(r.now(), overlap)
		if err != nil {
			return fmt.Errorf("prepare key rotation: %w", err)
		}
	}
	if rotation.Old.Fingerprint == "" || rotation.New.Fingerprint == "" {
		return errors.New("prepared key rotation is incomplete")
	}
	// Re-sign with the current instant on every attempt. The request is idempotent by public
	// key and Idempotency-Key, so a retry after a long outage must not carry an expired proof
	// timestamp.
	rotation.RequestedAt = r.now()
	proof := identity.NewRotationProof(
		r.rotation.AgentID,
		r.rotation.NodeID,
		rotation.Old.Fingerprint,
		base64.RawURLEncoding.EncodeToString(rotation.New.PublicKey),
		identity.AlgorithmMLDSA65,
		rotation.IdempotencyKey,
		rotation.RequestedAt,
	)
	signature, err := identity.SignRotation(proof, rotation.Old, r.now())
	if err != nil {
		return fmt.Errorf("sign key rotation proof: %w", err)
	}
	requestedAt := rotation.RequestedAt
	result, err := r.rotation.Client.RotateCredential(ctx, r.rotation.AgentID, generated.CredentialRotationRequest{
		CurrentKeySignature: base64.RawURLEncoding.EncodeToString(signature),
		NewPublicKey:        proof.NewPublicKey,
		NewKeyAlgorithm:     generated.AgentKeyAlgorithm(identity.AlgorithmMLDSA65),
		RequestedRotationAt: &requestedAt,
	}, rotation.IdempotencyKey)
	if err != nil {
		return fmt.Errorf("rotate Agent key: %w", err)
	}
	if err := store.CommitRotation(rotation, result.OverlapUntil, r.now()); err != nil {
		return fmt.Errorf("commit Agent key rotation: %w", err)
	}
	if err := r.updateStoredIdentity(ctx, result.Agent); err != nil {
		// The Control Plane already accepted the rotation. A stale local reference is a
		// display/diagnostic problem, not a reason to keep signing with the old key.
		r.logger.Warn("Agent identity reference was not refreshed after rotation",
			slog.String("error", err.Error()))
	}
	r.logger.Info("Agent identity key rotated",
		slog.String("superseded_fingerprint", result.SupersededFingerprint),
		slog.String("active_fingerprint", result.Agent.PublicKeyFingerprint),
		slog.Time("overlap_until", result.OverlapUntil))
	return nil
}

// updateStoredIdentity keeps the local identity reference's fingerprint and algorithm aligned
// with the key file after a rotation.
func (r *Runtime) updateStoredIdentity(ctx context.Context, agent domain.AgentIdentity) error {
	identities := state.NewIdentityStore(r.db)
	stored, err := identities.Load(ctx)
	if err != nil {
		return err
	}
	stored.PublicKeyFingerprint = agent.PublicKeyFingerprint
	stored.KeyAlgorithm = generated.AgentKeyAlgorithm(agent.KeyAlgorithm)
	stored.UpdatedAt = state.FormatTime(r.now())
	return identities.Save(ctx, stored)
}
