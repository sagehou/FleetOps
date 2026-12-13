// Package agents implements one-time Bootstrap, Agent enrollment and the node identity
// lifecycle.
//
// The bootstrap token is high-entropy, node-bound and stored only as a SHA-256 hash. It
// is returned exactly once, in the creation response; a replay cannot reconstruct it
// because plaintext is never persisted. Every consumption is one SQLite transaction
// that creates the pending identity, consumes the token, activates the identity and
// moves the node, so a crash or a concurrent attempt leaves either all of it or none.
//
// Issue #30 owns signing keys and signed operation authorization. This package stores
// the public key plus a non-secret fingerprint and reserves the mTLS field; it never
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
}

// Service implements app.AgentService.
type Service struct {
	store  persistence.Store
	clock  domain.Clock
	newID  func() (string, error)
	random io.Reader

	replayMu sync.Mutex
	replays  map[string]replayEntry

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
	return &Service{
		store:   config.Store,
		clock:   config.Clock,
		newID:   config.NewID,
		random:  config.Random,
		replays: make(map[string]replayEntry),
		nonces:  make(map[string]time.Time),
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
		return app.EnrollmentIssued2{}, ErrInvalidToken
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

// RotateCredential is owned by #30. It fails closed instead of inventing a parallel key
// rotation scheme or accepting a token as proof of possession.
func (s *Service) RotateCredential(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.CredentialRotation) (app.IdempotentResult[domain.AgentIdentity], error) {
	_ = ctx
	_ = actor
	_ = id
	_ = input
	return app.IdempotentResult[domain.AgentIdentity]{}, app.NewAuthError(app.AuthCodeDependencyUnavailable,
		"credential rotation is owned by #30; enrollment does not implement a second key lifecycle")
}

// RevokeAgent revokes an identity immediately and terminally.
func (s *Service) RevokeAgent(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, reasonCode string, reasonNote string) (app.IdempotentResult[domain.AgentIdentity], error) {
	if err := requireOperate(actor); err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, err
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
		return repos.Agents().RevokeAgentKeys(ctx, agent.ID, revokedAt)
	}); err != nil {
		return app.IdempotentResult[domain.AgentIdentity]{}, mapStoreError(err)
	}
	return app.IdempotentResult[domain.AgentIdentity]{Value: agent}, nil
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
	grants, grantErr := s.agentAuthorization(ctx, agent)
	if grantErr == nil {
		view.EffectivePermissions = grants.permissions
		view.EffectiveScope = grants.scopes
	}
	return view, nil
}

// SetGrants replaces the Agent's explicit permission and scope snapshot.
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
	requested := domain.UnionPermissions(input.Permissions)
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
	ownerPermissions, ownerScopes, err := s.owningUserGrants(ctx, agent.OwningUserID)
	if err != nil {
		return app.CapabilityView{}, err
	}
	if !domain.PermissionsSubset(requested, ownerPermissions) {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent grant would exceed the owning user's permissions")
	}
	scopes := input.Scopes
	if len(scopes) == 0 {
		scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}}
	}
	for _, scope := range scopes {
		if _, scopeErr := domain.NewResourceScope(scope.Type, scope.ID); scopeErr != nil {
			return app.CapabilityView{}, validationError("scopes", scopeErr.Error())
		}
	}
	callerCovers, err := s.scopesWithin(ctx, actor.Scopes, scopes)
	if err != nil {
		return app.CapabilityView{}, err
	}
	if !callerCovers {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent scope exceeds the caller's resource scope")
	}
	ownerCovers, err := s.scopesWithin(ctx, ownerScopes, scopes)
	if err != nil {
		return app.CapabilityView{}, err
	}
	if !ownerCovers {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent scope is outside the owning user's resource scope")
	}
	effectiveScopes := append([]domain.ResourceScope(nil), scopes...)
	now := s.now()
	err = s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.RBAC().SetAgentPermissionGrants(ctx, agent.ID, requested, actor.Principal.ID, now); err != nil {
			return err
		}
		if err := repos.RBAC().SetAgentScopeGrants(ctx, agent.ID, effectiveScopes, actor.Principal.ID, now); err != nil {
			return err
		}
		return s.appendGrantsAudit(ctx, repos, actor, agent, requested, effectiveScopes)
	})
	if err != nil {
		return app.CapabilityView{}, mapStoreError(err)
	}
	return s.ListCapabilities(ctx, actor, id)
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
func (s *Service) owningUserGrants(ctx context.Context, ownerID domain.UserID) ([]domain.Permission, []domain.ResourceScope, error) {
	owner, err := s.store.Users().GetUser(ctx, ownerID)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	if owner.Status != persistence.UserStatusActive {
		return nil, nil, app.NewAuthError(app.AuthCodePermissionDenied, "the owning user is not active")
	}
	authorization, err := s.store.Auth().GetAuthorization(ctx, ownerID)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	customRoles, err := s.store.RBAC().ListUserCustomRoles(ctx, ownerID)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	permissions := domain.PermissionsForRole(authorization.Role)
	for _, role := range customRoles {
		permissions = append(permissions, role.Permissions...)
	}
	scopes, err := s.expandOwnerScopes(ctx, authorization.Scopes)
	if err != nil {
		return nil, nil, mapStoreError(err)
	}
	return domain.UnionPermissions(permissions), scopes, nil
}

// appendGrantsAudit records a grant snapshot change with the Agent identity and requested scope.
func (s *Service) appendGrantsAudit(
	ctx context.Context,
	repos persistence.Repositories,
	actor app.Actor,
	agent domain.AgentIdentity,
	permissions []domain.Permission,
	scopes []domain.ResourceScope,
) error {
	now := s.now()
	transport := actor.Transport
	if transport == "" {
		transport = domain.TransportREST
	}
	permissionValues := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		permissionValues = append(permissionValues, string(permission))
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
			"agent_id":    agent.ID,
			"permissions": permissionValues,
			"scope_count": len(scopes),
		},
	}
	_, err = repos.Auth().AppendAuditEvent(ctx, event)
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
