// Package agents implements one-time Bootstrap, Agent enrollment and the node identity
// lifecycle.
//
// The bootstrap token is high-entropy, node-bound and stored only as a SHA-256 hash. It
// is returned exactly once, in the creation response; a replay cannot reconstruct it
// because plaintext is never persisted. Every consumption is one SQLite transaction
// that creates the pending identity, consumes the token, activates the identity and
// moves the node, so a crash or a concurrent attempt leaves either all of it or none.
//
// Issue #30 extends this package with key rotation, the dual-key overlap verifier and
// signed operation authorization. The Control Plane stores only public key material,
// non-secret fingerprints, key history and single-use authorization nonces; it never
// implements a parallel token-only identity.
package agents

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Errors callers map to a stable problem code.
var (
	// ErrForbidden reports a caller without the required role or resource scope.
	ErrForbidden = errors.New("agent operation is not authorized")
	// ErrInvalid reports a malformed enrollment or identity payload.
	ErrInvalid = errors.New("invalid agent identity request")
	// ErrNotFound reports a missing node, enrollment or identity.
	ErrNotFound = errors.New("agent identity resource not found")
	// ErrConflict reports an expired, consumed, revoked or already-enrolled token.
	ErrConflict = errors.New("agent identity conflicts with existing state")
	// ErrInvalidToken reports an unknown or malformed bootstrap token. It deliberately
	// has one form for both, so a caller cannot probe which token exists.
	ErrInvalidToken = errors.New("bootstrap token is not valid")
	// ErrIdempotencyConflict reports a reused creation key. The token is never stored, so
	// the original response cannot be replayed after a restart.
	ErrIdempotencyConflict = errors.New("enrollment idempotency key was already used")
	// ErrAuthorizationRejected reports a signed operation authorization that is expired,
	// replayed, bound to a different operation or signed by a key outside its window.
	ErrAuthorizationRejected = errors.New("signed operation authorization is not valid")
)

// Enrollment limits. They mirror the frozen contract.
const (
	// MinEnrollmentTTL is the shortest accepted bootstrap lifetime.
	MinEnrollmentTTL = 60 * time.Second
	// MaxEnrollmentTTL is the longest accepted bootstrap lifetime.
	MaxEnrollmentTTL = 24 * time.Hour
	// DefaultEnrollmentTTL is used when the client omits expiry.
	DefaultEnrollmentTTL = 15 * time.Minute
	// tokenBytes is the raw bootstrap entropy. 32 bytes is 256 bits; the contract's
	// minimum is 32 characters, and base64url expands this to 43.
	tokenBytes = 32
	// replayTTL bounds how long an in-process create replay can return the original
	// token. After it, the key is recorded but the plaintext is gone for good.
	replayTTL = 5 * time.Minute
	// replayEntries bounds the in-memory plaintext cache.
	replayEntries = 1024
	// DefaultKeyRotationInterval is how long an active Agent key may be used before the
	// Agent rotates it. The Control Plane records the deadline; the Agent enforces it.
	DefaultKeyRotationInterval = 90 * 24 * time.Hour
	// DefaultKeyOverlap is the dual-key window returned by a rotation.
	DefaultKeyOverlap = identity.DefaultKeyOverlap
)

// bootstrapCapabilities are the read-only capabilities an Agent receives at enrollment.
//
// Mutating capabilities are deliberately absent: they require an approved plan and the
// permission ceiling from #30/#31. An enrollment that granted them by default would be a
// privilege escalation path around the plan pipeline.
var bootstrapCapabilities = []domain.AgentCapability{
	{Kind: contract.AgentCapabilityKindInventory},
	{Kind: contract.AgentCapabilityKindMetrics},
	{Kind: contract.AgentCapabilityKindEvents},
	{Kind: contract.AgentCapabilityKindConfigSnapshot},
}

// Config configures the service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Clock supplies timestamps.
	Clock domain.Clock
	// NewID overrides identifier generation in tests.
	NewID func() (string, error)
	// Random supplies token entropy. A nil reader uses crypto/rand.
	Random io.Reader
	// Logger receives operational lines without token material.
	Logger *slog.Logger
	// RotationInterval is the key lifetime recorded after an enrollment or rotation. Zero
	// uses DefaultKeyRotationInterval.
	RotationInterval time.Duration
	// KeyOverlap is the dual-key verifier window after a rotation. Zero uses
	// DefaultKeyOverlap; values outside (0, identity.MaxKeyOverlap] are rejected.
	KeyOverlap time.Duration
	// TaskRevoker cancels the work an Agent holds when its authorization is revoked.
	// It is required for RevokeAgent: an identity must not be revoked while its pending
	// and running tasks keep going. The interface keeps this package independent of the
	// Task Engine's concrete service.
	TaskRevoker TaskRevoker
}

// TaskRevoker stops the tasks an Agent holds after its permission is revoked.
type TaskRevoker interface {
	ChangeGrantsTx(context.Context, persistence.Repositories, func() error) (func(), error)
	CancelOnPermissionRevocation(ctx context.Context, agentID domain.AgentIdentityID, reason string) (int, error)
}

// Service implements app.AgentService.
type Service struct {
	store  persistence.Store
	tasks  TaskRevoker
	clock  domain.Clock
	newID  func() (string, error)
	random io.Reader

	replayMu         sync.Mutex
	replays          map[string]replayEntry
	rotationInterval time.Duration
	keyOverlap       time.Duration

	nonceMu sync.Mutex
	nonces  map[string]time.Time
}

var _ app.AgentService = (*Service)(nil)

type replayEntry struct {
	requestHash string
	issued      app.EnrollmentIssued
	expires     time.Time
}

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("agents: store is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	if config.NewID == nil {
		config.NewID = idgen.UUID
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.RotationInterval <= 0 {
		config.RotationInterval = DefaultKeyRotationInterval
	}
	if config.KeyOverlap <= 0 {
		config.KeyOverlap = DefaultKeyOverlap
	}
	if config.KeyOverlap > identity.MaxKeyOverlap {
		return nil, fmt.Errorf("agents: key overlap exceeds %s", identity.MaxKeyOverlap)
	}
	return &Service{
		store:            config.Store,
		tasks:            config.TaskRevoker,
		clock:            config.Clock,
		newID:            config.NewID,
		random:           config.Random,
		replays:          make(map[string]replayEntry),
		rotationInterval: config.RotationInterval,
		keyOverlap:       config.KeyOverlap,
		nonces:           make(map[string]time.Time),
	}, nil
}

func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// ListAgents returns one page of Agent identities.
func (s *Service) ListAgents(ctx context.Context, actor app.Actor, filter app.AgentFilter, page app.PageRequest) (app.ListResult[domain.AgentIdentity], error) {
	if err := requireRead(actor); err != nil {
		return app.ListResult[domain.AgentIdentity]{}, err
	}
	for _, status := range filter.Statuses {
		if !contract.AgentIdentityLifecycleIsKnown(status) {
			return app.ListResult[domain.AgentIdentity]{}, validationError("status", "the status filter contains an undeclared value")
		}
	}
	scope := actor.NodeScope()
	result, err := s.store.Agents().ListAgentIdentities(ctx, persistence.AgentFilter{
		Statuses:        filter.Statuses,
		NodeID:          filter.NodeID,
		Scoped:          true,
		Unrestricted:    scope.Unrestricted,
		AllowedNodeIDs:  scope.NodeIDs,
		AllowedGroupIDs: scope.GroupIDs,
	}, persistence.Page{Cursor: page.Cursor, Limit: clampLimit(page.Limit), Descending: strings.EqualFold(strings.TrimSpace(page.Order), "desc")})
	if err != nil {
		return app.ListResult[domain.AgentIdentity]{}, mapStoreError(err)
	}
	items := make([]domain.AgentIdentity, 0, len(result.Items))
	items = append(items, result.Items...)
	return app.ListResult[domain.AgentIdentity]{
		Items: items,
		Page: app.Page{
			NextCursor: result.NextCursor,
			HasMore:    result.HasMore,
			Limit:      clampLimit(page.Limit),
		},
	}, nil
}

// GetAgent returns one identity after per-object authorization.
func (s *Service) GetAgent(ctx context.Context, actor app.Actor, id domain.AgentIdentityID) (domain.AgentIdentity, error) {
	if err := requireRead(actor); err != nil {
		return domain.AgentIdentity{}, err
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, id)
	if err != nil {
		return domain.AgentIdentity{}, mapStoreError(err)
	}
	allowed, err := s.canAccessAgent(ctx, actor, agent)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	if !allowed {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent is outside the caller's resource scope")
	}
	return agent, nil
}

// CreateEnrollment issues one node-bound bootstrap token.
//
// The caller must be authorized to manage Agents and cover the target node's resource scope.
// Reissuing revokes every still-issued token for the node in the same transaction, so there is
// never more than one usable bootstrap per node.
func (s *Service) CreateEnrollment(ctx context.Context, actor app.Actor, input app.EnrollmentInput) (app.IdempotentResult[app.EnrollmentIssued], error) {
	if err := requireOperate(actor); err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, err
	}
	if err := validateIdempotencyKey(input.IdempotencyKey); err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, err
	}
	if input.NodeID == "" {
		return app.IdempotentResult[app.EnrollmentIssued]{}, validationError("node_id", "a node id is required")
	}
	ttl := time.Duration(input.ExpiresInSeconds) * time.Second
	if ttl == 0 {
		ttl = DefaultEnrollmentTTL
	}
	if ttl < MinEnrollmentTTL || ttl > MaxEnrollmentTTL {
		return app.IdempotentResult[app.EnrollmentIssued]{}, validationError("expires_in_seconds", "enrollment expiry is outside the permitted range")
	}
	note := strings.TrimSpace(input.Note)
	if len(note) > 256 {
		return app.IdempotentResult[app.EnrollmentIssued]{}, validationError("note", "note must be at most 256 characters")
	}

	requestHash, err := enrollmentRequestHash(input.NodeID, int64(ttl/time.Second), note)
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, err
	}
	cacheKey := actor.Principal.ID + "\x00" + input.IdempotencyKey

	// A replay within the in-memory window is safe because the enrollment is still
	// issued. After the window (or a restart) the plaintext is gone and the request
	// fails closed rather than weakening the "returned once" rule.
	if issued, ok := s.replay(cacheKey, requestHash); ok {
		// The cached plaintext is only useful while the persisted record is still issued
		// and unexpired. Checking the row prevents a replay from advertising a token a
		// concurrent consumer has already burned.
		stored, loadErr := s.store.Enrollments().GetEnrollment(ctx, issued.Enrollment.ID)
		if loadErr == nil && stored.Status() == contract.EnrollmentStatusIssued && stored.ExpiresAt.After(s.now()) {
			return app.IdempotentResult[app.EnrollmentIssued]{Value: issued, Replayed: true}, nil
		}
	}

	node, err := s.store.Nodes().GetNode(ctx, input.NodeID)
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, mapStoreError(err)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		return app.IdempotentResult[app.EnrollmentIssued]{}, app.NewAuthError(app.AuthCodePermissionDenied, "the node is outside the caller's resource scope")
	}
	if err := validateEnrollableNode(node, false); err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, err
	}
	active, err := s.store.Agents().HasActiveAgentForNode(ctx, input.NodeID)
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, mapStoreError(err)
	}
	if active {
		return app.IdempotentResult[app.EnrollmentIssued]{}, app.NewAuthError(app.AuthCodeConflict, "the node already has an active Agent identity")
	}

	token, tokenHash, err := s.newToken()
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, err
	}
	enrollmentID, err := s.newID()
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, fmt.Errorf("generate enrollment id: %w", err)
	}
	now := s.now()
	enrollment, err := domain.NewEnrollment(enrollmentID, node.ID, now.Add(ttl), domain.Principal{
		Kind:        contract.PrincipalKindUser,
		ID:          actor.Principal.ID,
		DisplayName: actor.Principal.DisplayName,
	}, now)
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, validationError("expires_in_seconds", err.Error())
	}
	enrollment.Note = note
	enrollment.IdempotencyKey = input.IdempotencyKey
	enrollment.RequestHash = requestHash

	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		existing, findErr := repos.Enrollments().FindEnrollmentByIdempotencyKey(ctx, actor.Principal.ID, input.IdempotencyKey)
		if findErr == nil {
			_ = existing
			return ErrIdempotencyConflict
		}
		if !errors.Is(findErr, persistence.ErrNotFound) {
			return findErr
		}
		if _, revokeErr := repos.Enrollments().RevokeIssuedForNode(ctx, input.NodeID); revokeErr != nil {
			return revokeErr
		}
		if createErr := repos.Enrollments().CreateEnrollment(ctx, *enrollment, tokenHash); createErr != nil {
			return createErr
		}
		return nil
	})
	if err != nil {
		return app.IdempotentResult[app.EnrollmentIssued]{}, mapStoreError(err)
	}
	issued := app.EnrollmentIssued{Enrollment: *enrollment, BootstrapToken: token}
	s.remember(cacheKey, replayEntry{requestHash: requestHash, issued: issued, expires: time.Now().Add(replayTTL)})
	return app.IdempotentResult[app.EnrollmentIssued]{Value: issued}, nil
}

// CompleteEnrollment consumes a token and activates the device identity.
func (s *Service) CompleteEnrollment(ctx context.Context, input app.EnrollmentCompletion) (app.EnrollmentIssued2, error) {
	token := strings.TrimSpace(input.BootstrapToken)
	if token == "" {
		return app.EnrollmentIssued2{}, app.NewAuthError(app.AuthCodeUnauthenticated, "a bootstrap token is required")
	}
	if len(token) < 32 || len(token) > 256 {
		return app.EnrollmentIssued2{}, mapEnrollmentCompletionError(ErrInvalidToken)
	}
	if input.KeyAlgorithm != identity.AlgorithmMLDSA65 {
		return app.EnrollmentIssued2{}, validationError("key_algorithm", "the key algorithm is not approved")
	}
	if strings.TrimSpace(input.AgentVersion) == "" || len(input.AgentVersion) > 64 {
		return app.EnrollmentIssued2{}, validationError("agent_version", "agent_version must be between 1 and 64 characters")
	}
	hostname := strings.TrimSpace(input.ReportedHostname)
	if len(hostname) > 253 {
		return app.EnrollmentIssued2{}, validationError("reported_hostname", "reported_hostname must be at most 253 characters")
	}
	platform, err := sanitizePlatform(input.ReportedPlatform)
	if err != nil {
		return app.EnrollmentIssued2{}, err
	}
	publicKey, fingerprint, err := identity.ParsePublicKeyBase64(input.KeyAlgorithm, input.PublicKey)
	if err != nil {
		return app.EnrollmentIssued2{}, validationError("public_key", "the public key is not a valid ML-DSA-65 encoding")
	}
	tokenHash := hashToken(token)
	now := s.now()

	var result app.EnrollmentIssued2
	var expiredID domain.EnrollmentID
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		enrollment, findErr := repos.Enrollments().FindEnrollmentByTokenHash(ctx, tokenHash)
		if findErr != nil {
			if errors.Is(findErr, persistence.ErrNotFound) {
				return ErrInvalidToken
			}
			return findErr
		}
		if enrollment.Status() != contract.EnrollmentStatusIssued {
			return ErrConflict
		}
		if !enrollment.ExpiresAt.After(now) {
			// The status update must survive the rejected enrollment, so it is recorded
			// after this transaction rolls back rather than inside it.
			expiredID = enrollment.ID
			return ErrConflict
		}
		node, nodeErr := repos.Nodes().GetNode(ctx, enrollment.NodeID)
		if nodeErr != nil {
			return nodeErr
		}
		if err := validateEnrollableNode(node, true); err != nil {
			return err
		}
		active, activeErr := repos.Agents().HasActiveAgentForNode(ctx, node.ID)
		if activeErr != nil {
			return activeErr
		}
		if active {
			return ErrConflict
		}
		agentID, idErr := s.newID()
		if idErr != nil {
			return idErr
		}
		agent, identityErr := domain.NewAgentIdentity(agentID, node.ID, fingerprint, input.KeyAlgorithm, now)
		if identityErr != nil {
			return identityErr
		}
		agent.DisplayName = hostname
		agent.AgentVersion = input.AgentVersion
		agent.PublicKey = base64.RawURLEncoding.EncodeToString(publicKey)
		agent.Capabilities = append([]domain.AgentCapability(nil), bootstrapCapabilities...)
		rotationDue := now.Add(s.rotationInterval)
		agent.RotationDueAt = &rotationDue
		if createErr := repos.Agents().CreateAgentIdentity(ctx, *agent, enrollment.CreatedBy.ID); createErr != nil {
			return createErr
		}
		// Snapshot the capability-derived permissions at enrollment. A later permission
		// increase on the owning account must not silently widen this Agent; the owner's
		// current permissions are still intersected on every request to apply reductions.
		ownerPermissions, permErr := s.ownerPermissions(ctx, repos, enrollment.CreatedBy.ID)
		if permErr != nil {
			return permErr
		}
		bindings := make([]domain.AgentCapabilityKind, 0, len(bootstrapCapabilities))
		for _, capability := range bootstrapCapabilities {
			bindings = append(bindings, capability.Kind)
		}
		snapshot := domain.AgentEffectivePermissions(ownerPermissions, nil, bindings)
		if grantErr := repos.RBAC().SetAgentPermissionGrants(ctx, agent.ID, snapshot, enrollment.CreatedBy.ID, now); grantErr != nil {
			return grantErr
		}
		if triggerErr := agent.ApplyTrigger("enrollment_consumed", now); triggerErr != nil {
			return triggerErr
		}
		if updateErr := repos.Agents().UpdateAgentIdentity(ctx, *agent); updateErr != nil {
			return updateErr
		}
		if _, consumeErr := repos.Enrollments().ConsumeEnrollment(ctx, enrollment.ID, agent.ID, now); consumeErr != nil {
			return consumeErr
		}
		node.Hostname = hostname
		node.AgentRegistered = true
		node.Platform = platform
		node.UpdatedAt = now
		if updateErr := repos.Nodes().UpdateNode(ctx, node); updateErr != nil {
			return updateErr
		}
		agentIDValue := agent.ID
		owningUser := enrollment.CreatedBy.ID
		if auditErr := s.recordAudit(ctx, repos, domain.AuditActor{
			Principal:             domain.Principal{Kind: contract.PrincipalKindAgent, ID: agent.ID, DisplayName: agent.DisplayName},
			PrincipalKind:         contract.PrincipalKindAgent,
			OwningUserID:          &owningUser,
			AgentID:               &agentIDValue,
			CredentialFingerprint: agent.PublicKeyFingerprint,
		}, domain.AuditActionAgentEnrolled, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}},
			domain.TransportAgent, map[string]any{
				"agent_id":               agent.ID,
				"node_id":                node.ID,
				"key_algorithm":          string(agent.KeyAlgorithm),
				"public_key_fingerprint": agent.PublicKeyFingerprint,
				"rotation_due_at":        formatAuditTime(rotationDue),
			}); auditErr != nil {
			return auditErr
		}
		eventID, eventErr := s.newID()
		if eventErr != nil {
			return eventErr
		}
		event := domain.Event{
			ID:         eventID,
			Type:       contract.EventTypeNodeEnrolled,
			Severity:   contract.SeverityInfo,
			OccurredAt: now,
			NodeID:     &node.ID,
			Source:     "controlplane.enrollment",
			Payload:    map[string]any{"agent_id": agent.ID},
		}
		if _, recordErr := repos.Telemetry().RecordEvent(ctx, event, now); recordErr != nil {
			return recordErr
		}
		if node.Status() == contract.NodeStatusPending {
			if triggerErr := node.ApplyTrigger("enrollment_completed", now); triggerErr != nil {
				return triggerErr
			}
			if statusErr := repos.Nodes().UpdateNodeStatus(ctx, node); statusErr != nil {
				return statusErr
			}
		}
		result = app.EnrollmentIssued2{Agent: *agent, Node: node}
		return nil
	})
	if err != nil {
		if expiredID != "" {
			_, _ = s.store.Enrollments().ExpireEnrollment(ctx, expiredID, now)
		}
		return app.EnrollmentIssued2{}, mapEnrollmentCompletionError(err)
	}
	return result, nil
}

// RotateCredential replaces the Agent signing key after proof of possession.
//
// The current key signs a canonical rotation proof that binds the Agent, node, old and new
// fingerprints, requested instant and Idempotency-Key. The old key stays verifiable only until
// the returned overlap deadline. A retry after a lost response is idempotent: the new
// fingerprint is already active, and the proof is checked against the superseded key that is
// still inside its overlap window.
func (s *Service) RotateCredential(ctx context.Context, actor app.Actor, id domain.AgentIdentityID,
	input app.CredentialRotation) (app.IdempotentResult[app.CredentialRotationResult], error) {
	if actor.Principal.Kind != contract.PrincipalKindAgent || actor.Principal.ID != id {
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only the Agent that owns the identity may rotate its key")
	}
	if err := validateIdempotencyKey(input.IdempotencyKey); err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, err
	}
	if input.NewKeyAlgorithm != identity.AlgorithmMLDSA65 {
		return app.IdempotentResult[app.CredentialRotationResult]{}, validationError("new_key_algorithm", "the key algorithm is not approved")
	}
	newPublicKey, newFingerprint, err := identity.ParsePublicKeyBase64(input.NewKeyAlgorithm, input.NewPublicKey)
	if err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, validationError("new_public_key", "the new public key is not a valid ML-DSA-65 encoding")
	}
	signature, err := decodeRotationSignature(input.CurrentKeySignature)
	if err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, validationError("current_key_signature", "the current-key signature is not valid base64url")
	}
	requestedAt := input.RequestedRotationAt.UTC()
	if requestedAt.IsZero() {
		return app.IdempotentResult[app.CredentialRotationResult]{}, validationError("requested_rotation_at", "a signed rotation instant is required")
	}
	now := s.now()
	requestedSkew := now.Sub(requestedAt)
	if requestedSkew < 0 {
		requestedSkew = -requestedSkew
	}
	if requestedSkew > identity.RotationProofMaxAge {
		return app.IdempotentResult[app.CredentialRotationResult]{}, validationError("requested_rotation_at", "the rotation proof is outside its accepted window")
	}

	agent, err := s.store.Agents().GetAgentIdentity(ctx, id)
	if err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, mapStoreError(err)
	}
	switch agent.Status() {
	case contract.AgentIdentityStatusActive, contract.AgentIdentityStatusRotationRequired:
	case contract.AgentIdentityStatusRevoked:
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeConflict, "a revoked Agent identity cannot rotate its key")
	default:
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeConflict, "the Agent identity cannot rotate its key from its current state")
	}
	keys, err := s.store.Agents().ListAgentIdentityKeys(ctx, id)
	if err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, mapStoreError(err)
	}
	active, ok := activeAgentKey(keys)
	if !ok {
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeConflict, "the Agent identity has no active key")
	}

	proof := identity.RotationProof{
		AgentID:               agent.ID,
		NodeID:                agent.NodeID,
		SupersededFingerprint: active.Fingerprint,
		NewPublicKey:          input.NewPublicKey,
		NewKeyAlgorithm:       input.NewKeyAlgorithm,
		RequestedAt:           requestedAt.Format(time.RFC3339Nano),
		IdempotencyKey:        input.IdempotencyKey,
	}

	// A durable Idempotency-Key record distinguishes a lost-response retry from a second
	// rotation. The same key with the same new fingerprint replays; the same key with a
	// different new fingerprint is an idempotency conflict.
	record, recordErr := s.store.Agents().GetAgentKeyRotation(ctx, id, input.IdempotencyKey)
	if recordErr != nil && !errors.Is(recordErr, persistence.ErrNotFound) {
		return app.IdempotentResult[app.CredentialRotationResult]{}, mapStoreError(recordErr)
	}
	if recordErr == nil {
		if record.NewFingerprint != newFingerprint {
			return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeIdempotencyConflict,
				"the rotation idempotency key was already used with a different new key")
		}
		if agent.PublicKeyFingerprint != record.NewFingerprint {
			return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeConflict,
				"the rotation has already been superseded by a later key")
		}
		for _, key := range keys {
			if key.Fingerprint != record.SupersededFingerprint || !key.IsVerifiableAt(now) {
				continue
			}
			keyPublic, parseErr := decodeAgentKey(key)
			if parseErr != nil {
				continue
			}
			candidate := proof
			candidate.SupersededFingerprint = record.SupersededFingerprint
			if verifyErr := identity.VerifyRotation(keyPublic, candidate, signature, now); verifyErr != nil {
				continue
			}
			return app.IdempotentResult[app.CredentialRotationResult]{
				Value: app.CredentialRotationResult{
					Agent:                 agent,
					SupersededFingerprint: record.SupersededFingerprint,
					OverlapUntil:          record.OverlapUntil,
				},
				Replayed: true,
			}, nil
		}
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeUnauthenticated,
			"the rotation retry does not match the accepted proof")
	}

	// A lost response from a rotation recorded before the idempotency table existed can still be
	// recovered while the old key is inside its overlap window.
	if newFingerprint == active.Fingerprint {
		for _, key := range keys {
			if key.Status != domain.AgentKeyStatusSuperseded || !key.IsVerifiableAt(now) {
				continue
			}
			keyPublic, parseErr := decodeAgentKey(key)
			if parseErr != nil {
				continue
			}
			candidate := proof
			candidate.SupersededFingerprint = key.Fingerprint
			if verifyErr := identity.VerifyRotation(keyPublic, candidate, signature, now); verifyErr != nil {
				continue
			}
			overlapUntil := now
			if key.OverlapUntil != nil {
				overlapUntil = *key.OverlapUntil
			}
			return app.IdempotentResult[app.CredentialRotationResult]{
				Value: app.CredentialRotationResult{
					Agent:                 agent,
					SupersededFingerprint: key.Fingerprint,
					OverlapUntil:          overlapUntil,
				},
				Replayed: true,
			}, nil
		}
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeUnauthenticated,
			"the new key is already active but the proof does not match a superseded key")
	}

	activePublic, err := decodeAgentKey(active)
	if err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, err
	}
	if err := identity.VerifyRotation(activePublic, proof, signature, now); err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeUnauthenticated,
			"the current-key signature is not valid")
	}

	overlapUntil := now.Add(s.keyOverlap)
	newKey := domain.AgentIdentityKey{
		AgentID:     agent.ID,
		Fingerprint: newFingerprint,
		Algorithm:   input.NewKeyAlgorithm,
		PublicKey:   base64.RawURLEncoding.EncodeToString(newPublicKey),
		Status:      domain.AgentKeyStatusActive,
		CreatedAt:   now,
	}
	expectedStatus := agent.Status()
	agent.KeyAlgorithm = input.NewKeyAlgorithm
	agent.PublicKeyFingerprint = newFingerprint
	agent.PublicKey = newKey.PublicKey
	agent.KeyCreatedAt = now
	rotationDue := now.Add(s.rotationInterval)
	agent.RotationDueAt = &rotationDue
	agent.UpdatedAt = now
	if agent.Status() == contract.AgentIdentityStatusRotationRequired {
		if err := agent.ApplyTrigger("rotation_completed", now); err != nil {
			return app.IdempotentResult[app.CredentialRotationResult]{}, app.NewAuthError(app.AuthCodeConflict, "the Agent identity cannot complete rotation from its current state")
		}
	}

	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		// Re-read inside the write transaction so a concurrent revocation or another rotation
		// cannot be overwritten by the stale status gathered above.
		current, loadErr := repos.Agents().GetAgentIdentity(ctx, agent.ID)
		if loadErr != nil {
			return loadErr
		}
		if current.Status() != expectedStatus || current.PublicKeyFingerprint != active.Fingerprint {
			return persistence.ErrConflict
		}
		if rotateErr := repos.Agents().RotateAgentIdentityKey(ctx, agent.ID, active.Fingerprint, newKey, overlapUntil); rotateErr != nil {
			return rotateErr
		}
		if updateErr := repos.Agents().UpdateAgentIdentity(ctx, agent); updateErr != nil {
			return updateErr
		}
		if recordErr := repos.Agents().CreateAgentKeyRotation(ctx, domain.AgentKeyRotation{
			AgentID:               agent.ID,
			IdempotencyKey:        input.IdempotencyKey,
			NewFingerprint:        newFingerprint,
			SupersededFingerprint: active.Fingerprint,
			OverlapUntil:          overlapUntil,
			CreatedAt:             now,
		}); recordErr != nil {
			if errors.Is(recordErr, persistence.ErrConflict) {
				return ErrIdempotencyConflict
			}
			return recordErr
		}
		agentIDValue := agent.ID
		owningUser := agent.OwningUserID
		return s.recordAudit(ctx, repos, domain.AuditActor{
			Principal:             domain.Principal{Kind: contract.PrincipalKindAgent, ID: agent.ID, DisplayName: agent.DisplayName},
			PrincipalKind:         contract.PrincipalKindAgent,
			OwningUserID:          &owningUser,
			AgentID:               &agentIDValue,
			CredentialFingerprint: newFingerprint,
		}, domain.AuditActionAgentKeyRotated, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}},
			domain.TransportAgent, map[string]any{
				"agent_id":               agent.ID,
				"node_id":                agent.NodeID,
				"superseded_fingerprint": active.Fingerprint,
				"new_fingerprint":        newFingerprint,
				"key_algorithm":          string(input.NewKeyAlgorithm),
				"overlap_until":          formatAuditTime(overlapUntil),
				"rotation_due_at":        formatAuditTime(rotationDue),
			})
	})
	if err != nil {
		return app.IdempotentResult[app.CredentialRotationResult]{}, mapStoreError(err)
	}
	return app.IdempotentResult[app.CredentialRotationResult]{
		Value: app.CredentialRotationResult{
			Agent:                 agent,
			SupersededFingerprint: active.Fingerprint,
			OverlapUntil:          overlapUntil,
		},
	}, nil
}

// RevokeAgent revokes an identity immediately and terminally.
func (s *Service) RevokeAgent(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, reasonCode string, reasonNote string) (app.IdempotentResult[domain.AgentIdentity], error) {
	if err := requireOperate(actor); err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, err
	}
	if s.tasks == nil {
		// Revoking the identity without stopping its work would leave a running operation
		// untouched after its authorization was withdrawn. Refuse instead of half-revoking.
		return app.IdempotentResult[domain.AgentIdentity]{}, app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"task revocation is not wired; refusing to revoke an Agent whose work cannot be stopped")
	}
	reasonCode = strings.TrimSpace(reasonCode)
	reasonNote = strings.TrimSpace(reasonNote)
	if reasonCode == "" || len(reasonCode) > 64 || len(reasonNote) > 512 {
		return app.IdempotentResult[domain.AgentIdentity]{}, validationError("reason_code", "a reason code of at most 64 characters is required")
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, id)
	if err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, mapStoreError(err)
	}
	allowed, err := s.canAccessAgent(ctx, actor, agent)
	if err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, err
	}
	if !allowed {
		return app.IdempotentResult[domain.AgentIdentity]{}, app.NewAuthError(app.AuthCodePermissionDenied, "the Agent is outside the caller's resource scope")
	}
	if agent.Status() == contract.AgentIdentityStatusRevoked {
		// A replay must retry the stop as well: an earlier call may have committed the
		// identity revocation and then failed to reach the Task Engine.
		if err := s.stopHeldTasks(ctx, agent.ID, reasonCode); err != nil {
			return app.IdempotentResult[domain.AgentIdentity]{Value: agent, Replayed: true}, err
		}
		return app.IdempotentResult[domain.AgentIdentity]{Value: agent, Replayed: true}, nil
	}
	if err := agent.ApplyTrigger("revoked", s.now()); err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, app.NewAuthError(app.AuthCodeConflict, "the Agent identity cannot be revoked from its current state")
	}
	agent.RevocationReason = reasonCode
	if reasonNote != "" {
		agent.RevocationReason = reasonCode + ": " + reasonNote
	}
	revokedAt := s.now()
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if updateErr := repos.Agents().UpdateAgentIdentity(ctx, agent); updateErr != nil {
			return updateErr
		}
		if revokeErr := repos.Agents().RevokeAgentKeys(ctx, agent.ID, revokedAt); revokeErr != nil {
			return revokeErr
		}
		agentIDValue := agent.ID
		return s.recordAudit(ctx, repos, domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
			AgentID:       &agentIDValue,
		}, domain.AuditActionAgentRevoked, []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}},
			actor.Transport, map[string]any{
				"agent_id":    agent.ID,
				"node_id":     agent.NodeID,
				"reason_code": reasonCode,
				"revoked_at":  formatAuditTime(revokedAt),
				"fingerprint": agent.PublicKeyFingerprint,
			})
	}); err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, mapStoreError(err)
	}
	// The identity is committed first: a failure here must not leave it active. A caller that
	// retries reaches the replay branch above, which retries this same idempotent stop.
	if err := s.stopHeldTasks(ctx, agent.ID, reasonCode); err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{Value: agent}, err
	}
	return app.IdempotentResult[domain.AgentIdentity]{Value: agent}, nil
}

// stopHeldTasks cancels or stops every task the Agent holds through the Task Engine.
func (s *Service) stopHeldTasks(ctx context.Context, id domain.AgentIdentityID, reason string) error {
	if _, err := s.tasks.CancelOnPermissionRevocation(ctx, id, reason); err != nil {
		return fmt.Errorf("cancel tasks held by the revoked Agent: %w", err)
	}
	return nil
}

// ListCapabilities returns the granted capabilities and the effective grants.
//
// The effective permission and scope sets are recomputed from current storage. A permission
// reduction on the owning account, or a narrowing of the Agent snapshot, is visible on the next
// read; nothing is cached between requests.
func (s *Service) ListCapabilities(ctx context.Context, actor app.Actor, id domain.AgentIdentityID) (app.CapabilityView, error) {
	agent, err := s.GetAgent(ctx, actor, id)
	if err != nil {
		return app.CapabilityView{}, err
	}
	view := app.CapabilityView{
		AgentID:              agent.ID,
		Capabilities:         append([]domain.AgentCapability(nil), agent.Capabilities...),
		EffectivePermissions: []domain.Permission{},
		EffectiveScope:       []domain.ResourceScope{},
		GrantedAt:            agent.CreatedAt,
	}
	grants, grantErr := agentAuthorization(ctx, s.store, agent)
	if grantErr == nil {
		view.EffectivePermissions = grants.permissions
		view.EffectiveScope = grants.scopes
	}
	return view, nil
}

// SetGrants replaces only the supplied parts of an Agent snapshot.
func (s *Service) SetGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput) (app.CapabilityView, error) {
	if err := requireOperate(actor); err != nil {
		return app.CapabilityView{}, err
	}
	agent, err := s.GetAgent(ctx, actor, id)
	if err != nil {
		return app.CapabilityView{}, err
	}
	if agent.Status() == contract.AgentIdentityStatusRevoked {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodeConflict, "a revoked Agent cannot receive grants")
	}
	if input.Permissions == nil && input.Scopes == nil {
		return app.CapabilityView{}, validationError("grants", "provide permissions or scopes")
	}
	requested := domain.UnionPermissions(input.Permissions)
	if len(requested) != len(input.Permissions) {
		return app.CapabilityView{}, validationError("permissions", "duplicate permission")
	}
	for _, permission := range requested {
		if !domain.IsKnownPermission(permission) {
			return app.CapabilityView{}, validationError("permissions", "the grant contains an undeclared permission")
		}
	}
	callerPermissions := actor.Permissions
	if callerPermissions == nil {
		callerPermissions = domain.PermissionsForRole(actor.Role)
	}
	if !domain.PermissionsSubset(requested, callerPermissions) {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent grant contains a permission the caller does not hold")
	}
	scopes := input.Scopes
	seen := make(map[domain.ResourceScope]bool, len(scopes))
	for _, scope := range scopes {
		if seen[scope] {
			return app.CapabilityView{}, validationError("scopes", "duplicate scope")
		}
		seen[scope] = true
		if _, scopeErr := domain.NewResourceScope(scope.Type, scope.ID); scopeErr != nil {
			return app.CapabilityView{}, validationError("scopes", scopeErr.Error())
		}
	}
	callerCovers, err := scopesWithin(ctx, s.store, actor.Scopes, scopes)
	if err != nil {
		return app.CapabilityView{}, err
	}
	if !callerCovers {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent scope exceeds the caller's resource scope")
	}
	now := s.now()
	if s.tasks == nil {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "task authorization check unavailable")
	}
	err = persistence.GrantChangeTx(s.tasks.ChangeGrantsTx).Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		before, _, err := repos.RBAC().AgentGrantVersion(ctx, id)
		if err != nil {
			return err
		}
		previous, err := repos.RBAC().ListAgentScopeGrants(ctx, id)
		if err != nil {
			return err
		}
		// An omitted permission set must not become a new explicit snapshot,
		// especially for a legacy identity with residual permission rows.
		permissions := requested
		if input.Permissions == nil {
			fresh, err := repos.Agents().GetAgentIdentity(ctx, id)
			if err != nil {
				return err
			}
			current, err := agentAuthorization(ctx, repos, fresh)
			if err != nil {
				return err
			}
			permissions = current.permissions
		}
		if !domain.PermissionsSubset(permissions, callerPermissions) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the preserved grant exceeds the caller's permissions")
		}
		allowed, err := scopesWithin(ctx, repos, actor.Scopes, previous)
		if err != nil {
			return err
		}
		if !allowed {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the existing scope exceeds the caller's scope")
		}
		effectiveScopes := scopes
		if scopes == nil {
			effectiveScopes = previous
		}
		if err := verifyGrantChange(ctx, repos, actor, agent, permissions, effectiveScopes, previous); err != nil {
			return err
		}
		if err := validateGrantTargets(ctx, repos, scopes); err != nil {
			return err
		}
		if input.Permissions != nil {
			if err := repos.RBAC().SetAgentPermissionGrants(ctx, id, permissions, actor.Principal.ID, now); err != nil {
				return err
			}
		}
		if scopes != nil {
			if err := repos.RBAC().SetAgentScopeGrants(ctx, id, scopes, actor.Principal.ID, now); err != nil {
				return err
			}
		}
		after, _, err := repos.RBAC().AgentGrantVersion(ctx, id)
		if err != nil {
			return err
		}
		return s.appendGrantsAudit(ctx, repos, actor, agent, permissions, effectiveScopes, before, after)
	})
	if err != nil {
		return app.CapabilityView{}, mapStoreError(err)
	}
	return s.ListCapabilities(ctx, actor, id)
}

func validateGrantTargets(ctx context.Context, repos persistence.Repositories, scopes []domain.ResourceScope) error {
	for _, scope := range scopes {
		var err error
		switch scope.Type {
		case contract.ScopeTypeInstance:
			continue
		case contract.ScopeTypeNode:
			_, err = repos.Nodes().GetNode(ctx, scope.ID)
		case contract.ScopeTypeNodeGroup:
			_, err = repos.NodeGroups().GetNodeGroup(ctx, scope.ID)
		case contract.ScopeTypeResource:
			_, err = repos.Telemetry().GetResource(ctx, scope.ID)
		default:
			return validationError("scopes", "unknown scope type")
		}
		if errors.Is(err, persistence.ErrNotFound) {
			return validationError("scopes", "unknown target")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// SetCapabilities replaces the Agent's granted capability families.
//
// This is the explicit grant an operator needs before an Agent may claim a mutating task type.
// Enrollment deliberately grants only read-only capabilities, so a lifecycle capability must be
// added here rather than being inherited from the owner's role. The method records the change in
// the audit chain and re-reads the effective view; it never grants a permission the owner lacks.
func (s *Service) SetCapabilities(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, capabilities []domain.AgentCapability) (app.CapabilityView, error) {
	if err := requireOperate(actor); err != nil {
		return app.CapabilityView{}, err
	}
	agent, err := s.GetAgent(ctx, actor, id)
	if err != nil {
		return app.CapabilityView{}, err
	}
	if agent.Status() == contract.AgentIdentityStatusRevoked {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodeConflict, "a revoked Agent cannot receive capabilities")
	}
	if len(capabilities) > 128 {
		return app.CapabilityView{}, validationError("capabilities", "no more than 128 capabilities may be granted")
	}
	seen := make(map[domain.AgentCapabilityKind]struct{}, len(capabilities))
	normalized := make([]domain.AgentCapability, 0, len(capabilities))
	var targets []domain.ResourceScope
	derived := make([]domain.Permission, 0, len(capabilities)*2)
	for _, capability := range capabilities {
		kind, parseErr := contract.ParseAgentCapabilityKind(string(capability.Kind))
		if parseErr != nil {
			return app.CapabilityView{}, validationError("capabilities", parseErr.Error())
		}
		if _, duplicate := seen[kind]; duplicate {
			return app.CapabilityView{}, validationError("capabilities", "a capability is listed twice")
		}
		seen[kind] = struct{}{}
		if len(capability.Scope) > 64 {
			return app.CapabilityView{}, validationError("capabilities", "a capability may carry at most 64 scopes")
		}
		for _, scope := range capability.Scope {
			if _, scopeErr := domain.NewResourceScope(scope.Type, scope.ID); scopeErr != nil {
				return app.CapabilityView{}, validationError("capabilities", scopeErr.Error())
			}
		}
		targets = append(targets, capability.Scope...)
		normalized = append(normalized, domain.AgentCapability{
			Kind:        kind,
			Scope:       append([]domain.ResourceScope(nil), capability.Scope...),
			Constraints: copyStringMap(capability.Constraints),
		})
		derived = append(derived, domain.AgentCapabilityPermissions(kind)...)
	}
	// A capability maps onto a fixed permission set. Granting it must never grant a permission
	// the caller or the owning user does not hold; the Agent ceiling still intersects on every
	// request, but refusing the escalation here makes the boundary visible at the grant.
	derived = domain.UnionPermissions(derived)
	callerPermissions := actor.Permissions
	if callerPermissions == nil {
		callerPermissions = domain.PermissionsForRole(actor.Role)
	}
	if !domain.PermissionsSubset(derived, callerPermissions) {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the capability grants a permission the caller does not hold")
	}
	now := s.now()
	if s.tasks == nil {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "task authorization check unavailable")
	}
	err = persistence.GrantChangeTx(s.tasks.ChangeGrantsTx).Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		if err := verifyGrantChange(ctx, repos, actor, agent, derived, targets, nil); err != nil {
			return err
		}
		current, err := repos.Agents().GetAgentIdentity(ctx, agent.ID)
		if err != nil {
			return err
		}
		lost := withdrawnWrites(current.Capabilities, seen)
		removed, err := repos.RBAC().RemoveAgentHostWrites(ctx, current.OwningUserID, &current.ID, lost)
		if err != nil {
			return err
		}
		if err := repos.Agents().SetAgentCapabilities(ctx, agent.ID, normalized, actor.Principal.ID, now); err != nil {
			return err
		}
		return s.appendCapabilitiesAudit(ctx, repos, actor, current, normalized, removed, now)
	})
	if err != nil {
		return app.CapabilityView{}, mapStoreError(err)
	}
	return s.ListCapabilities(ctx, actor, id)
}

// appendCapabilitiesAudit records one capability replacement in the shared chain.
func (s *Service) appendCapabilitiesAudit(ctx context.Context, repos persistence.Repositories, actor app.Actor, agent domain.AgentIdentity, capabilities []domain.AgentCapability, removed int, now domain.Timestamp) error {
	eventID, err := s.newID()
	if err != nil {
		return err
	}
	kinds := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		kinds = append(kinds, string(capability.Kind))
	}
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportREST
	}
	event := domain.AuditEvent{
		ID:         eventID,
		OccurredAt: now,
		RecordedAt: now,
		Action:     domain.AuditActionAgentGrantsChanged,
		Outcome:    domain.AuditOutcomeSuccess,
		Actor: domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
		},
		Target:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}},
		Transport:   transport,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: map[string]any{
			"agent_id":                  agent.ID,
			"capabilities":              kinds,
			"removed_host_write_grants": removed,
		},
	}
	_, err = repos.Audit().AppendAuditEvent(ctx, event)
	return err
}

// copyStringMap copies a constraint map without sharing its backing storage.
func copyStringMap(source map[string]string) map[string]string {
	if len(source) == 0 {
		return nil
	}
	copied := make(map[string]string, len(source))
	for key, value := range source {
		copied[key] = value
	}
	return copied
}

// ownerPermissions returns the owning account's current effective permission set inside the
// caller's transaction. It is used at enrollment time to snapshot the Agent ceiling.
func (s *Service) ownerPermissions(ctx context.Context, repos persistence.Repositories, ownerID domain.UserID) ([]domain.Permission, error) {
	owner, err := repos.Users().GetUser(ctx, ownerID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	if owner.Status != persistence.UserStatusActive {
		return nil, ErrInvalidToken
	}
	authorization, err := repos.Auth().GetAuthorization(ctx, ownerID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	customRoles, err := repos.RBAC().ListUserCustomRoles(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	permissions := domain.PermissionsForRole(authorization.Role)
	for _, role := range customRoles {
		permissions = append(permissions, role.Permissions...)
	}
	return domain.UnionPermissions(permissions), nil
}

// owningUserGrants returns the owning account's current permissions and expanded scopes.
func owningUserGrants(ctx context.Context, repos persistence.Repositories, ownerID domain.UserID) ([]domain.Permission, []domain.ResourceScope, error) {
	owner, err := repos.Users().GetUser(ctx, ownerID)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	if owner.Status != persistence.UserStatusActive {
		return nil, nil, app.NewAuthError(app.AuthCodePermissionDenied, "the owning user is not active")
	}
	authorization, err := repos.Auth().GetAuthorization(ctx, ownerID)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	customRoles, err := repos.RBAC().ListUserCustomRoles(ctx, ownerID)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	permissions := domain.PermissionsForRole(authorization.Role)
	for _, role := range customRoles {
		permissions = append(permissions, role.Permissions...)
	}
	scopes, err := expandOwnerScopes(ctx, repos, authorization.Scopes)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	return domain.UnionPermissions(permissions), scopes, nil
}

// Re-read both ceilings under the lock that replaces the snapshot. A role
// reduction committed after the request was authenticated must win the race.
func verifyGrantChange(ctx context.Context, repos persistence.Repositories, actor app.Actor, expected domain.AgentIdentity, requested []domain.Permission, scopes, previous []domain.ResourceScope) error {
	agent, err := repos.Agents().GetAgentIdentity(ctx, expected.ID)
	if err != nil {
		return err
	}
	if agent.Status() == contract.AgentIdentityStatusRevoked || agent.NodeID != expected.NodeID || agent.OwningUserID != expected.OwningUserID {
		return app.NewAuthError(app.AuthCodeConflict, "the Agent binding changed during authorization")
	}
	var caller app.Actor
	switch actor.Principal.Kind {
	case contract.PrincipalKindUser:
		caller.Principal = actor.Principal
		caller.Permissions, caller.Scopes, err = owningUserGrants(ctx, repos, actor.Principal.ID)
	case contract.PrincipalKindAgent:
		identity, readErr := repos.Agents().GetAgentIdentity(ctx, actor.Principal.ID)
		if readErr != nil {
			return readErr
		}
		caller, err = CurrentAgentGrants(ctx, repos, identity)
		if errors.Is(err, ErrInvalidToken) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the granting Agent is no longer active")
		}
	default:
		return app.NewAuthError(app.AuthCodePermissionDenied, "the caller cannot manage Agent grants")
	}
	if err != nil {
		return err
	}
	if err := requireRead(caller); err != nil {
		return err
	}
	if err := requireOperate(caller); err != nil {
		return err
	}
	ownerPermissions, ownerScopes, err := owningUserGrants(ctx, repos, agent.OwningUserID)
	if err != nil {
		return err
	}
	if !domain.PermissionsSubset(requested, caller.Permissions) || !domain.PermissionsSubset(requested, ownerPermissions) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the grant exceeds current permissions")
	}
	// A manager must be allowed to replace the old scope. The owner only
	// needs to cover the result, so a stale broad grant can be repaired.
	visible, err := scopesWithin(ctx, repos, caller.Scopes, previous)
	if err != nil {
		return err
	}
	if !visible {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the current grant exceeds the caller's scope")
	}
	targets := append([]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}}, scopes...)
	for _, ceiling := range [][]domain.ResourceScope{caller.Scopes, ownerScopes} {
		allowed, err := scopesWithin(ctx, repos, ceiling, targets)
		if err != nil {
			return err
		}
		if !allowed {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the grant exceeds current scope")
		}
	}
	return nil
}

// appendGrantsAudit records a grant snapshot change with the Agent identity and requested scope.
func (s *Service) appendGrantsAudit(
	ctx context.Context,
	repos persistence.Repositories,
	actor app.Actor,
	agent domain.AgentIdentity,
	permissions []domain.Permission,
	scopes []domain.ResourceScope,
	before, after int64,
) error {
	now := s.now()
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportREST
	}
	eventID, err := s.newID()
	if err != nil {
		return err
	}
	event := domain.AuditEvent{
		ID:         eventID,
		OccurredAt: now,
		RecordedAt: now,
		Action:     domain.AuditActionAgentGrantsChanged,
		Outcome:    domain.AuditOutcomeSuccess,
		Actor: domain.AuditActor{
			Principal:     actor.Principal,
			PrincipalKind: actor.Principal.Kind,
			OwningUserID:  actor.OwningUserID,
		},
		Target:      append([]domain.ResourceScope(nil), scopes...),
		Transport:   transport,
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: map[string]any{
			"agent_id":         agent.ID,
			"permission_count": len(permissions),
			"scope_count":      len(scopes),
			"version_before":   before,
			"version_after":    after,
		},
	}
	_, err = repos.Audit().AppendAuditEvent(ctx, event)
	return err
}

// RevokeEnrollment revokes an unused bootstrap token.
func (s *Service) RevokeEnrollment(ctx context.Context, actor app.Actor, id domain.EnrollmentID) (domain.Enrollment, error) {
	if err := requireOperate(actor); err != nil {
		return domain.Enrollment{}, err
	}
	enrollment, err := s.store.Enrollments().GetEnrollment(ctx, id)
	if err != nil {
		return domain.Enrollment{}, mapStoreError(err)
	}
	node, nodeErr := s.store.Nodes().GetNode(ctx, enrollment.NodeID)
	if nodeErr != nil {
		return domain.Enrollment{}, mapStoreError(nodeErr)
	}
	if !domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID) {
		return domain.Enrollment{}, app.NewAuthError(app.AuthCodePermissionDenied, "the enrollment's node is outside the caller's resource scope")
	}
	switch enrollment.Status() {
	case contract.EnrollmentStatusIssued:
		revoked, revokeErr := s.store.Enrollments().RevokeEnrollment(ctx, id)
		if revokeErr != nil {
			return domain.Enrollment{}, mapStoreError(revokeErr)
		}
		return revoked, nil
	case contract.EnrollmentStatusRevoked:
		return enrollment, nil
	default:
		return domain.Enrollment{}, app.NewAuthError(app.AuthCodeConflict, "a consumed or expired enrollment cannot be revoked")
	}
}

func (s *Service) newToken() (string, string, error) {
	raw := make([]byte, tokenBytes)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return "", "", fmt.Errorf("read bootstrap token entropy: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	return token, hashToken(token), nil
}

func hashToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (s *Service) remember(key string, entry replayEntry) {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	now := time.Now()
	for existing, value := range s.replays {
		if now.After(value.expires) {
			delete(s.replays, existing)
		}
	}
	if len(s.replays) >= replayEntries {
		return
	}
	s.replays[key] = entry
}

func (s *Service) replay(key, requestHash string) (app.EnrollmentIssued, bool) {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	entry, ok := s.replays[key]
	if !ok || time.Now().After(entry.expires) {
		delete(s.replays, key)
		return app.EnrollmentIssued{}, false
	}
	if entry.requestHash != requestHash {
		return app.EnrollmentIssued{}, false
	}
	return entry.issued, true
}

func validateEnrollableNode(node domain.Node, completing bool) error {
	switch node.Status() {
	case contract.NodeStatusPending:
		return nil
	case contract.NodeStatusActive:
		// Re-enrollment after the previous identity was revoked is allowed. The node is
		// already active, so completion does not apply the pending -> active trigger.
		return nil
	case contract.NodeStatusDegraded, contract.NodeStatusUnreachable:
		if completing {
			return nil
		}
		return app.NewAuthError(app.AuthCodeConflict, "the node is not awaiting enrollment")
	default:
		return app.NewAuthError(app.AuthCodeConflict, "the node cannot accept an enrollment in its current state")
	}
}

func sanitizePlatform(platform domain.PlatformInfo) (domain.PlatformInfo, error) {
	limits := []struct {
		field string
		value string
		max   int
	}{
		{"reported_platform.os", platform.OS, 64},
		{"reported_platform.os_version", platform.OSVersion, 128},
		{"reported_platform.kernel", platform.Kernel, 128},
		{"reported_platform.architecture", platform.Architecture, 16},
		{"reported_platform.machine_id_hash", platform.MachineIDHash, 128},
		{"reported_platform.virtualization", platform.Virtualization, 64},
	}
	for _, entry := range limits {
		if len(entry.value) > entry.max {
			return domain.PlatformInfo{}, validationError(entry.field, "reported platform field is too long")
		}
	}
	switch platform.Architecture {
	case "", "amd64", "arm64", "unknown":
	default:
		return domain.PlatformInfo{}, validationError("reported_platform.architecture", "the architecture is not one of amd64, arm64 or unknown")
	}
	return platform, nil
}

func enrollmentRequestHash(nodeID domain.NodeID, expiresSeconds int64, note string) (string, error) {
	payload := struct {
		NodeID           string `json:"node_id"`
		ExpiresInSeconds int64  `json:"expires_in_seconds"`
		Note             string `json:"note"`
	}{NodeID: nodeID, ExpiresInSeconds: expiresSeconds, Note: note}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode enrollment request: %w", err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func requireRead(actor app.Actor) error {
	if !actor.Can(domain.PermissionAgentsRead) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot read fleet resources")
	}
	return nil
}

func requireOperate(actor app.Actor) error {
	if !actor.Can(domain.PermissionAgentsManage) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot operate fleet resources")
	}
	return nil
}

func hasInstanceScope(actor app.Actor) bool {
	for _, scope := range actor.Scopes {
		if scope.Type == contract.ScopeTypeInstance {
			return true
		}
	}
	return false
}

// canAccessAgent resolves the node's direct group so a parent-group grant covers Agent
// identities in descendant groups. The node row is the authority for group membership.
func (s *Service) canAccessAgent(ctx context.Context, actor app.Actor, agent domain.AgentIdentity) (bool, error) {
	if hasInstanceScope(actor) {
		return true, nil
	}
	node, err := s.store.Nodes().GetNode(ctx, agent.NodeID)
	if err != nil {
		return false, mapStoreError(err)
	}
	return domain.ScopeCoversNode(actor.Scopes, node.ID, node.NodeGroupID), nil
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return persistence.DefaultPageLimit
	}
	if limit > persistence.MaxPageLimit {
		return persistence.MaxPageLimit
	}
	return limit
}

func validateIdempotencyKey(key string) error {
	if key == "" {
		return app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required")
	}
	if len(key) < 8 || len(key) > 128 {
		return validationError("Idempotency-Key", "idempotency key must be between 8 and 128 characters")
	}
	for _, char := range key {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '.', char == '_', char == ':', char == '-':
		default:
			return validationError("Idempotency-Key", "idempotency key contains an unsupported character")
		}
	}
	return nil
}

// SignedAuthorizationRequest is one Agent-signed operation envelope plus the bindings the
// target handler knows independently.
type SignedAuthorizationRequest struct {
	Authorization identity.SignedAuthorization
	Signature     []byte
	Expected      identity.AuthorizationExpectation
}

// SignedAuthorizationDecision is the verified Agent identity and the key that signed it.
type SignedAuthorizationDecision struct {
	Agent          domain.AgentIdentity
	KeyFingerprint string
}

// VerifySignedAuthorization verifies a signed operation at the Control Plane's injected clock.
//
// It re-reads the identity and its key history on every call, so revocation and the end of a
// rotation overlap take effect on the next request without a cache to invalidate. The nonce is
// consumed only after the signature verified, so an attacker cannot burn an Agent's nonce with a
// forged envelope.
func (s *Service) VerifySignedAuthorization(ctx context.Context, request SignedAuthorizationRequest) (SignedAuthorizationDecision, error) {
	authorization := request.Authorization
	now := s.now()
	if err := authorization.Validate(now); err != nil {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: %w", ErrAuthorizationRejected, err)
	}
	if err := authorization.VerifyBindings(request.Expected); err != nil {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: %w", ErrAuthorizationRejected, err)
	}
	if len(request.Signature) == 0 {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: signature is missing", ErrAuthorizationRejected)
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, authorization.AgentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return SignedAuthorizationDecision{}, fmt.Errorf("%w: identity is not active", ErrAuthorizationRejected)
		}
		return SignedAuthorizationDecision{}, fmt.Errorf("read Agent identity: %w", err)
	}
	if agent.Status() != contract.AgentIdentityStatusActive {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: identity is not active", ErrAuthorizationRejected)
	}
	if authorization.NodeID != agent.NodeID {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: identity does not own the signed node", ErrAuthorizationRejected)
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, authorization.IssuedAt)
	if err != nil {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: issued_at is not a valid instant", ErrAuthorizationRejected)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, authorization.ExpiresAt)
	if err != nil {
		return SignedAuthorizationDecision{}, fmt.Errorf("%w: expires_at is not a valid instant", ErrAuthorizationRejected)
	}
	keys, err := s.store.Agents().ListAgentIdentityKeys(ctx, agent.ID)
	if err != nil {
		return SignedAuthorizationDecision{}, fmt.Errorf("read Agent key history: %w", err)
	}
	if len(keys) == 0 {
		// A record enrolled before the key-history migration has only the identity row. It is
		// still a valid active key, but it has no overlap history to offer.
		keys = []domain.AgentIdentityKey{{
			AgentID:     agent.ID,
			Fingerprint: agent.PublicKeyFingerprint,
			Algorithm:   agent.KeyAlgorithm,
			PublicKey:   agent.PublicKey,
			Status:      domain.AgentKeyStatusActive,
			CreatedAt:   agent.KeyCreatedAt,
		}}
	}
	verifier := identity.MLDSA65Verifier{}
	for _, key := range keys {
		if authorization.KeyFingerprint != "" && authorization.KeyFingerprint != key.Fingerprint {
			continue
		}
		if !key.IsVerifiableAt(now) || !key.WasCreatedAtOrBefore(issuedAt.Add(identity.MaxClockSkew)) {
			continue
		}
		publicKey, parseErr := decodeAgentKey(key)
		if parseErr != nil {
			continue
		}
		if verifyErr := verifier.VerifyAuthorizationAt(authorization, request.Signature, publicKey, now); verifyErr != nil {
			continue
		}
		accepted, consumeErr := s.store.Agents().ConsumeAuthorizationNonce(ctx, agent.ID,
			authorization.Nonce, now, expiresAt.Add(identity.MaxClockSkew))
		if consumeErr != nil {
			return SignedAuthorizationDecision{}, fmt.Errorf("record authorization nonce: %w", consumeErr)
		}
		if !accepted {
			return SignedAuthorizationDecision{}, fmt.Errorf("%w: nonce has already been used", ErrAuthorizationRejected)
		}
		return SignedAuthorizationDecision{Agent: agent, KeyFingerprint: key.Fingerprint}, nil
	}
	return SignedAuthorizationDecision{}, fmt.Errorf("%w: no eligible key verified the signature", ErrAuthorizationRejected)
}

// activeAgentKey returns the one active key. More than one active key is a corrupt history and
// is treated as no active key rather than choosing one arbitrarily.
func activeAgentKey(keys []domain.AgentIdentityKey) (domain.AgentIdentityKey, bool) {
	var active domain.AgentIdentityKey
	found := false
	for _, key := range keys {
		if key.Status != domain.AgentKeyStatusActive {
			continue
		}
		if found {
			return domain.AgentIdentityKey{}, false
		}
		active = key
		found = true
	}
	return active, found
}

// decodeAgentKey validates the stored public key against its fingerprint.
func decodeAgentKey(key domain.AgentIdentityKey) ([]byte, error) {
	publicKey, fingerprint, err := identity.ParsePublicKeyBase64(key.Algorithm, key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse stored Agent public key: %w", err)
	}
	if fingerprint != key.Fingerprint {
		return nil, errors.New("stored Agent public key does not match its fingerprint")
	}
	return publicKey, nil
}

// decodeRotationSignature accepts the contract's base64 string in raw or padded form.
func decodeRotationSignature(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("signature is empty")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.StdEncoding.DecodeString(value)
}

// recordAudit appends one identity key event inside the caller's write transaction.
func (s *Service) recordAudit(ctx context.Context, repos persistence.Repositories, actor domain.AuditActor,
	action string, target []domain.ResourceScope, transport domain.TransportKind, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate audit event id: %w", err)
	}
	if actor.PrincipalKind == "" {
		actor.PrincipalKind = actor.Principal.Kind
	}
	if transport == "" {
		transport = domain.TransportInternal
	}
	now := s.now()
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     contract.AuditOutcomeSuccess,
		Actor:       actor,
		Target:      target,
		Transport:   transport,
		Sensitivity: contract.SensitivitySensitive,
		Detail:      detail,
	}
	if _, err := repos.Audit().AppendAuditEvent(ctx, event); err != nil {
		return fmt.Errorf("append identity audit event: %w", err)
	}
	return nil
}

func formatAuditTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func validationError(field, detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrIdempotencyConflict):
		return app.NewAuthError(app.AuthCodeIdempotencyConflict, "the enrollment idempotency key was already used")
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the requested resource was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the request conflicts with existing state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the request is not storable")
	default:
		return err
	}
}

func mapEnrollmentCompletionError(err error) error {
	switch {
	case errors.Is(err, ErrInvalidToken):
		return app.NewAuthError(app.AuthCodeUnauthenticated, "the bootstrap token is not valid")
	case errors.Is(err, ErrConflict), errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the bootstrap token is expired, consumed or revoked")
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeUnauthenticated, "the bootstrap token is not valid")
	case errors.Is(err, domain.ErrStateTransition):
		return app.NewAuthError(app.AuthCodeConflict, "the node or identity state does not accept this enrollment")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the enrollment is not storable")
	default:
		return err
	}
}
