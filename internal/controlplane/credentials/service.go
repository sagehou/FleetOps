// Package credentials owns MCP Agent credentials, opaque bearer tokens and OAuth
// client-credentials exchange (Issue #37).
//
// The package is the application service: the REST adapter translates a request into one call
// here, and the MCP transport authenticates a bearer value through AuthenticateBearer. Every
// authorization decision is made against the Agent's current permission snapshot intersected with
// its owning user's current grants; a credential is never an authorization snapshot.
//
// No method returns or logs a stored plaintext value. A secret is presented exactly once at
// creation or rotation, and the store keeps a SHA-256 digest only.
package credentials

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/app"
	agentservice "github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/credential"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Sentinel errors are returned by the authentication paths so a transport can map them without
// inspecting a detail string. They never contain a presented value.
var (
	// ErrInvalidCredential reports a missing, expired, rotated or revoked bearer value.
	ErrInvalidCredential = errors.New("the credential is missing, expired or revoked")
	// ErrInvalidClient reports an OAuth client id/secret pair that cannot exchange a token.
	ErrInvalidClient = errors.New("the client credentials are not valid")
)

// AgentAccess is the narrow authorization port this service needs from the Agent application
// service.
type AgentAccess interface {
	// GetAgent returns one Agent after the caller's read/manage authorization and resource
	// scope have been applied.
	GetAgent(ctx context.Context, actor app.Actor, id domain.AgentIdentityID) (domain.AgentIdentity, error)
	// ResolveAgentActor re-reads the Agent identity and every grant and returns the ceiling
	// actor the MCP surface authorizes against.
	ResolveAgentActor(ctx context.Context, id domain.AgentIdentityID) (app.Actor, error)
}

// ReminderSink receives one expiry warning. The default implementation appends an audit event;
// a deployment may additionally deliver it through the notification pipeline.
type ReminderSink interface {
	Remind(ctx context.Context, credential domain.AgentCredential, remaining time.Duration) error
}

// RotationSink receives a newly rotated OAuth client secret so an external secret manager can
// deliver it to the client. The plaintext is handed over exactly once and is never logged.
type RotationSink interface {
	Deliver(ctx context.Context, credential domain.AgentCredential, secret string, previousExpiresAt domain.Timestamp) error
}

// Config wires the credential service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Issuer is the instance identity bound to every OAuth client credential. Defaults to
	// "fleetops"; a production deployment sets its public origin.
	Issuer string
	// Agents is required: this service never reads an Agent identity directly.
	Agents AgentAccess
	// Clock defaults to the system UTC clock.
	Clock domain.Clock
	// NewID defaults to uuid.NewString. Tests inject a deterministic generator.
	NewID func() (string, error)
	// AccessTokenTTL is the opaque access-token lifetime. Defaults to 30 minutes, as the
	// product baseline requires. It is bounded to one day.
	AccessTokenTTL time.Duration
	// ClientSecretOverlap is how long a rotated OAuth client secret remains usable. Defaults
	// to one hour and is bounded to one day.
	ClientSecretOverlap time.Duration
	// ReminderWindow is how long before expiry a reminder is emitted. Defaults to seven days.
	ReminderWindow time.Duration
	// MaxCredentialsPerAgent bounds the number of credentials one Agent may hold. Defaults to
	// 20 so a runaway script cannot grow the table without bound.
	MaxCredentialsPerAgent int
	// RotationInterval is how long an OAuth client secret may live before the automatic
	// rotation pass replaces it. Defaults to 30 days; zero uses the default.
	RotationInterval time.Duration
	// Rotations receives the new secret from an automatic pass. Without it, automatic rotation
	// refuses to run: rotating a secret with no delivery path would strand the client.
	Rotations RotationSink
	// Reminders is optional; when nil an audit event is still written by RemindExpiring.
	Reminders ReminderSink
	// Logger receives counts and stable identifiers only, never a credential value.
	Logger *slog.Logger
}

// Service implements app.CredentialService.
type Service struct {
	store          persistence.Store
	agents         AgentAccess
	issuer         string
	clock          domain.Clock
	newID          func() (string, error)
	tokenTTL       time.Duration
	overlap        time.Duration
	reminderWindow time.Duration
	maxPerAgent    int
	rotation       time.Duration
	rotations      RotationSink
	reminders      ReminderSink
	logger         *slog.Logger

	now func() domain.Timestamp
}

// New validates the configuration and builds the service.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("credentials: a Store is required")
	}
	if config.Agents == nil {
		return nil, errors.New("credentials: an AgentAccess is required")
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	issuer := strings.TrimSpace(config.Issuer)
	if issuer == "" {
		issuer = "fleetops"
	}
	if len(issuer) > 256 {
		return nil, errors.New("credentials: issuer must be at most 256 characters")
	}
	newID := config.NewID
	if newID == nil {
		newID = func() (string, error) { return uuid.NewString(), nil }
	}
	tokenTTL := config.AccessTokenTTL
	if tokenTTL == 0 {
		tokenTTL = 30 * time.Minute
	}
	if tokenTTL < time.Minute || tokenTTL > 24*time.Hour {
		return nil, errors.New("credentials: access-token lifetime must be between one minute and one day")
	}
	overlap := config.ClientSecretOverlap
	if overlap == 0 {
		overlap = time.Hour
	}
	if overlap < time.Minute || overlap > 24*time.Hour {
		return nil, errors.New("credentials: client-secret overlap must be between one minute and one day")
	}
	reminderWindow := config.ReminderWindow
	if reminderWindow == 0 {
		reminderWindow = 7 * 24 * time.Hour
	}
	if reminderWindow <= 0 || reminderWindow > 90*24*time.Hour {
		return nil, errors.New("credentials: reminder window must be between zero and 90 days")
	}
	maxPerAgent := config.MaxCredentialsPerAgent
	if maxPerAgent == 0 {
		maxPerAgent = 20
	}
	if maxPerAgent < 1 || maxPerAgent > 100 {
		return nil, errors.New("credentials: maximum credentials per Agent must be between 1 and 100")
	}
	rotation := config.RotationInterval
	if rotation == 0 {
		rotation = 30 * 24 * time.Hour
	}
	if rotation < time.Hour || rotation > 365*24*time.Hour {
		return nil, errors.New("credentials: client-secret rotation interval must be between one hour and one year")
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Service{
		store:          config.Store,
		agents:         config.Agents,
		issuer:         issuer,
		clock:          clock,
		newID:          newID,
		tokenTTL:       tokenTTL,
		overlap:        overlap,
		reminderWindow: reminderWindow,
		maxPerAgent:    maxPerAgent,
		rotation:       rotation,
		rotations:      config.Rotations,
		reminders:      config.Reminders,
		logger:         logger,
		now:            func() domain.Timestamp { return clock.Now().UTC() },
	}, nil
}

// ListCredentials returns the credentials attached to one Agent.
func (s *Service) ListCredentials(ctx context.Context, actor app.Actor, agentID domain.AgentIdentityID) ([]domain.AgentCredential, error) {
	if _, err := s.authorize(ctx, actor, agentID, false); err != nil {
		return nil, err
	}
	credentials, err := s.store.Credentials().ListCredentials(ctx, agentID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return credentials, nil
}

// CreateCredential issues a static token or OAuth client.
func (s *Service) CreateCredential(ctx context.Context, actor app.Actor, input app.CredentialCreateInput) (app.CredentialIssued, error) {
	agent, err := s.authorize(ctx, actor, input.AgentID, true)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	if agent.Status() != contract.AgentIdentityStatusActive {
		return app.CredentialIssued{}, app.NewAuthError(app.AuthCodeConflict, "only an active Agent can receive a credential")
	}
	if !input.Kind.IsKnown() {
		return app.CredentialIssued{}, validationError("kind", "the credential kind is not declared")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || len(name) > 128 {
		return app.CredentialIssued{}, validationError("name", "a credential name of at most 128 characters is required")
	}
	expiresAt, err := s.resolveExpiry(input)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	now := s.now()
	id, err := s.newID()
	if err != nil {
		return app.CredentialIssued{}, fmt.Errorf("generate credential id: %w", err)
	}
	if len(id) != 36 {
		return app.CredentialIssued{}, fmt.Errorf("generate credential id: generated id is not a UUID")
	}
	issuer := ""
	if input.Kind == domain.CredentialKindOAuthClient {
		issuer = strings.TrimSpace(input.Issuer)
		if issuer == "" {
			issuer = s.issuer
		}
	} else if strings.TrimSpace(input.Issuer) != "" {
		return app.CredentialIssued{}, validationError("issuer", "a static token must not declare an issuer")
	}
	secretValue, clientID, secret, err := s.newSecret(input.Kind, "", now)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	record := domain.AgentCredential{
		ID:        id,
		AgentID:   input.AgentID,
		Kind:      input.Kind,
		Name:      name,
		Status:    domain.CredentialStatusActive,
		ClientID:  clientID,
		Issuer:    issuer,
		ExpiresAt: expiresAt,
		CreatedBy: actor.Principal.ID,
		CreatedAt: now,
		UpdatedAt: now,
		Secrets:   []domain.CredentialSecret{secret},
	}
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		// The bound is checked inside the write transaction. A pre-check outside it would let
		// concurrent creators all observe the same count and exceed the documented ceiling.
		existing, listErr := repos.Credentials().ListCredentials(ctx, input.AgentID)
		if listErr != nil {
			return listErr
		}
		if len(existing) >= s.maxPerAgent {
			return persistence.ErrConflict
		}
		if createErr := repos.Credentials().CreateCredential(ctx, record); createErr != nil {
			return createErr
		}
		return s.appendAudit(ctx, repos, auditActor(actor), domain.AuditActionCredentialCreated,
			agentScopes(agent), actor.Transport, credentialAuditDetail(record, secret))
	}); err != nil {
		return app.CredentialIssued{}, mapStoreError(err)
	}
	return app.CredentialIssued{
		Credential: record,
		Secret:     secretValue,
		ClientID:   clientID,
	}, nil
}

// RotateCredential replaces the active secret. The old secret is revoked immediately for a
// static token and remains usable only inside the configured overlap for an OAuth client.
func (s *Service) RotateCredential(ctx context.Context, actor app.Actor, agentID domain.AgentIdentityID, credentialID domain.CredentialID) (app.CredentialIssued, error) {
	agent, err := s.authorize(ctx, actor, agentID, true)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	existing, err := s.loadCredential(ctx, agentID, credentialID)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	if !existing.ActiveAt(s.now()) {
		return app.CredentialIssued{}, app.NewAuthError(app.AuthCodeConflict, "a revoked or expired credential cannot be rotated")
	}
	now := s.now()
	clientID := ""
	if existing.Kind == domain.CredentialKindOAuthClient {
		clientID = existing.ClientID
	}
	secretValue, clientID, secret, err := s.newSecret(existing.Kind, clientID, now)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	var previousNotAfter *domain.Timestamp
	if existing.Kind == domain.CredentialKindOAuthClient {
		at := now.Add(s.overlap)
		previousNotAfter = &at
	}
	rotation := persistence.CredentialRotation{
		NewSecret:        secret,
		PreviousNotAfter: previousNotAfter,
		At:               now,
	}
	var updated domain.AgentCredential
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var rotateErr error
		updated, rotateErr = repos.Credentials().RotateSecret(ctx, credentialID, rotation)
		if rotateErr != nil {
			return rotateErr
		}
		detail := credentialAuditDetail(updated, secret)
		if previousNotAfter != nil {
			detail["previous_secret_expires_at"] = previousNotAfter.UTC().Format(time.RFC3339Nano)
		}
		return s.appendAudit(ctx, repos, auditActor(actor), domain.AuditActionCredentialRotated,
			agentScopes(agent), actor.Transport, detail)
	}); err != nil {
		return app.CredentialIssued{}, mapStoreError(err)
	}
	return app.CredentialIssued{
		Credential:              updated,
		Secret:                  secretValue,
		ClientID:                clientID,
		PreviousSecretExpiresAt: previousNotAfter,
	}, nil
}

// RevokeCredential is terminal and effective on the next request.
func (s *Service) RevokeCredential(ctx context.Context, actor app.Actor, agentID domain.AgentIdentityID, credentialID domain.CredentialID, reason string) (domain.AgentCredential, error) {
	agent, err := s.authorize(ctx, actor, agentID, true)
	if err != nil {
		return domain.AgentCredential{}, err
	}
	existing, err := s.loadCredential(ctx, agentID, credentialID)
	if err != nil {
		return domain.AgentCredential{}, err
	}
	if existing.Status == domain.CredentialStatusRevoked {
		return existing, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "operator_revoked"
	}
	if len(reason) > 256 {
		return domain.AgentCredential{}, validationError("reason", "the revocation reason is too long")
	}
	var updated domain.AgentCredential
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var revokeErr error
		updated, revokeErr = repos.Credentials().RevokeCredential(ctx, credentialID, reason, s.now())
		if revokeErr != nil {
			return revokeErr
		}
		detail := credentialAuditDetail(updated, domain.CredentialSecret{})
		detail["reason"] = reason
		return s.appendAudit(ctx, repos, auditActor(actor), domain.AuditActionCredentialRevoked,
			agentScopes(agent), actor.Transport, detail)
	}); err != nil {
		return domain.AgentCredential{}, mapStoreError(err)
	}
	return updated, nil
}

// clientCredential authenticates an OAuth client id/secret pair bound to one issuer.
func (s *Service) clientCredential(ctx context.Context, issuer, clientID, clientSecret string) (domain.AgentCredential, error) {
	issuer = strings.TrimSpace(issuer)
	clientID = strings.TrimSpace(clientID)
	if issuer == "" || clientID == "" || clientSecret == "" || len(clientSecret) > 512 {
		return domain.AgentCredential{}, invalidClientError()
	}
	now := s.now()
	record, err := s.store.Credentials().GetCredentialByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			// Hash the presented value even when the client is unknown so the response time
			// does not distinguish an unknown client from a wrong secret.
			_ = credential.Hash(clientSecret)
			return domain.AgentCredential{}, invalidClientError()
		}
		return domain.AgentCredential{}, mapStoreError(err)
	}
	if record.Kind != domain.CredentialKindOAuthClient || !record.ActiveAt(now) {
		return domain.AgentCredential{}, invalidClientError()
	}
	if subtle.ConstantTimeCompare([]byte(record.Issuer), []byte(issuer)) != 1 {
		return domain.AgentCredential{}, invalidClientError()
	}
	presented := credential.Hash(clientSecret)
	for _, secret := range record.Secrets {
		if secret.Purpose != domain.CredentialSecretPurposeClientSecret || !secret.UsableAt(now) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(secret.Hash), []byte(presented)) == 1 {
			return record, nil
		}
	}
	return domain.AgentCredential{}, invalidClientError()
}

// IssueClientCredentialsToken exchanges an OAuth client id and secret for a short-lived opaque
// access token. The secret is never accepted as a bearer value.
func (s *Service) IssueClientCredentialsToken(ctx context.Context, issuer, clientID, clientSecret string) (app.OAuthAccessToken, error) {
	record, err := s.clientCredential(ctx, issuer, clientID, clientSecret)
	if err != nil {
		return app.OAuthAccessToken{}, err
	}
	now := s.now()
	tokenValue, err := credential.Generate(credential.PrefixAccessToken)
	if err != nil {
		return app.OAuthAccessToken{}, fmt.Errorf("generate access token: %w", err)
	}
	hash := credential.Hash(tokenValue)
	expiresAt := now.Add(s.tokenTTL)
	secret := domain.CredentialSecret{
		Hash:        hash,
		Fingerprint: credential.Fingerprint(hash),
		Purpose:     domain.CredentialSecretPurposeAccessToken,
		CreatedAt:   now,
		NotAfter:    &expiresAt,
	}
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return repos.Credentials().InsertSecret(ctx, record.ID, secret)
	}); err != nil {
		return app.OAuthAccessToken{}, mapStoreError(err)
	}
	// Expired access tokens are not evidence and need not be retained. A failure to prune is
	// not a reason to fail a successful exchange; the next attempt retries it.
	if _, pruneErr := s.store.Credentials().DeleteExpiredSecrets(ctx, now.Add(-time.Hour)); pruneErr != nil {
		s.logger.Warn("prune expired access tokens", "error", pruneErr)
	}
	return app.OAuthAccessToken{
		AccessToken: tokenValue,
		TokenType:   "Bearer",
		ExpiresIn:   int(s.tokenTTL.Seconds()),
	}, nil
}

// RotateClientSecret is the client-authenticated rotation path. The current secret (including
// a still-valid previous overlap secret) proves possession; no human actor is involved. The new
// secret is shown once and the old secret keeps the configured overlap.
func (s *Service) RotateClientSecret(ctx context.Context, issuer, clientID, clientSecret string) (app.CredentialIssued, error) {
	record, err := s.clientCredential(ctx, issuer, clientID, clientSecret)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	now := s.now()
	secretValue, newClientID, secret, err := s.newSecret(record.Kind, record.ClientID, now)
	if err != nil {
		return app.CredentialIssued{}, err
	}
	overlapUntil := now.Add(s.overlap)
	rotation := persistence.CredentialRotation{
		NewSecret:        secret,
		PreviousNotAfter: &overlapUntil,
		At:               now,
	}
	agent, agentErr := s.store.Agents().GetAgentIdentity(ctx, record.AgentID)
	if agentErr != nil {
		return app.CredentialIssued{}, mapStoreError(agentErr)
	}
	var updated domain.AgentCredential
	if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var rotateErr error
		updated, rotateErr = repos.Credentials().RotateSecret(ctx, record.ID, rotation)
		if rotateErr != nil {
			return rotateErr
		}
		detail := credentialAuditDetail(updated, secret)
		detail["previous_secret_expires_at"] = overlapUntil.UTC().Format(time.RFC3339Nano)
		detail["automatic"] = false
		owning := agent.OwningUserID
		return s.appendAudit(ctx, repos, domain.AuditActor{
			Principal:     domain.Principal{Kind: contract.PrincipalKindAgent, ID: record.AgentID},
			PrincipalKind: contract.PrincipalKindAgent,
			OwningUserID:  &owning,
			AgentID:       &record.AgentID,
		}, domain.AuditActionCredentialRotated, agentScopes(agent), domain.TransportMCP, detail)
	}); err != nil {
		return app.CredentialIssued{}, mapStoreError(err)
	}
	return app.CredentialIssued{
		Credential:              updated,
		Secret:                  secretValue,
		ClientID:                newClientID,
		PreviousSecretExpiresAt: &overlapUntil,
	}, nil
}

// AutoRotateDue is the timed rotation pass. It only operates on OAuth clients whose current
// secret is older than the configured interval and refuses to run without a RotationSink: a
// rotation that no secret manager can deliver would strand the client after the overlap ends.
func (s *Service) AutoRotateDue(ctx context.Context, now domain.Timestamp) (int, error) {
	if s.rotations == nil {
		return 0, errors.New("credentials: automatic rotation requires a RotationSink")
	}
	due, err := s.store.Credentials().ListOAuthCredentialsDueForRotation(ctx, now, now.Add(-s.rotation))
	if err != nil {
		return 0, mapStoreError(err)
	}
	rotated := 0
	for _, candidate := range due {
		record, loadErr := s.store.Credentials().GetCredential(ctx, candidate.ID)
		if loadErr != nil {
			return rotated, mapStoreError(loadErr)
		}
		if record.Kind != domain.CredentialKindOAuthClient || !record.ActiveAt(now) {
			continue
		}
		agent, agentErr := s.store.Agents().GetAgentIdentity(ctx, record.AgentID)
		if agentErr != nil {
			return rotated, mapStoreError(agentErr)
		}
		secretValue, _, secret, secretErr := s.newSecret(record.Kind, record.ClientID, now)
		if secretErr != nil {
			return rotated, secretErr
		}
		overlapUntil := now.Add(s.overlap)
		rotation := persistence.CredentialRotation{
			NewSecret:        secret,
			PreviousNotAfter: &overlapUntil,
			At:               now,
		}
		var updated domain.AgentCredential
		if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			var rotateErr error
			updated, rotateErr = repos.Credentials().RotateSecret(ctx, record.ID, rotation)
			if rotateErr != nil {
				return rotateErr
			}
			detail := credentialAuditDetail(updated, secret)
			detail["previous_secret_expires_at"] = overlapUntil.UTC().Format(time.RFC3339Nano)
			detail["automatic"] = true
			return s.appendAudit(ctx, repos, domain.AuditActor{
				Principal:     domain.Principal{Kind: contract.PrincipalKindService, ID: "credential-rotation"},
				PrincipalKind: contract.PrincipalKindService,
			}, domain.AuditActionCredentialRotated, agentScopes(agent), domain.TransportInternal, detail)
		}); err != nil {
			return rotated, mapStoreError(err)
		}
		if deliverErr := s.rotations.Deliver(ctx, updated, secretValue, overlapUntil); deliverErr != nil {
			// The new secret is live and the old one is still inside its overlap. Record the
			// delivery failure rather than rolling back; the operator can rotate manually.
			s.logger.Error("automatic credential rotation delivery failed", "credential_id", record.ID, "error", deliverErr)
			continue
		}
		rotated++
	}
	return rotated, nil
}

// AuthenticateBearer resolves a presented static token or access token to the current Agent
// actor. The credential lookup proves possession; the Agent lookup loads the current permission
// ceiling. No result is cached between requests.
func (s *Service) AuthenticateBearer(ctx context.Context, token string) (app.Actor, error) {
	token = strings.TrimSpace(token)
	if len(token) < 20 || len(token) > 512 {
		return app.Actor{}, ErrInvalidCredential
	}
	now := s.now()
	hash := credential.Hash(token)
	secret, record, err := s.store.Credentials().FindSecret(ctx, hash, now)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.Actor{}, ErrInvalidCredential
		}
		return app.Actor{}, fmt.Errorf("read credential: %w", err)
	}
	if !record.ActiveAt(now) || !secret.UsableAt(now) {
		return app.Actor{}, ErrInvalidCredential
	}
	switch secret.Purpose {
	case domain.CredentialSecretPurposeStaticToken:
		if record.Kind != domain.CredentialKindStaticToken {
			return app.Actor{}, ErrInvalidCredential
		}
	case domain.CredentialSecretPurposeAccessToken:
		if record.Kind != domain.CredentialKindOAuthClient {
			return app.Actor{}, ErrInvalidCredential
		}
	default:
		// A client secret is not a bearer token.
		return app.Actor{}, ErrInvalidCredential
	}
	actor, err := s.agents.ResolveAgentActor(ctx, record.AgentID)
	if err != nil {
		if errors.Is(err, agentservice.ErrInvalidToken) {
			return app.Actor{}, ErrInvalidCredential
		}
		return app.Actor{}, fmt.Errorf("resolve Agent actor: %w", err)
	}
	actor.Transport = domain.TransportMCP
	return actor, nil
}

// RemindExpiring emits one reminder per active credential approaching its expiry. The reminder
// is marked only after the sink succeeds, so a failed delivery is retried on the next pass.
func (s *Service) RemindExpiring(ctx context.Context, now domain.Timestamp) (int, error) {
	if now.IsZero() {
		now = s.now()
	}
	due, err := s.store.Credentials().ListCredentialsDueForReminder(ctx, now, now.Add(s.reminderWindow))
	if err != nil {
		return 0, mapStoreError(err)
	}
	reminded := 0
	for _, record := range due {
		remaining := time.Duration(0)
		if record.ExpiresAt != nil {
			remaining = record.ExpiresAt.Sub(now)
		}
		if s.reminders != nil {
			if remindErr := s.reminders.Remind(ctx, record, remaining); remindErr != nil {
				s.logger.Warn("credential expiry reminder failed", "credential_id", record.ID, "error", remindErr)
				continue
			}
		}
		if err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
			if markErr := repos.Credentials().MarkCredentialReminderSent(ctx, record.ID, now); markErr != nil {
				return markErr
			}
			detail := map[string]any{
				"credential_id":   record.ID,
				"agent_id":        record.AgentID,
				"kind":            string(record.Kind),
				"expires_at":      formatOptional(record.ExpiresAt),
				"remaining_hours": int64(remaining / time.Hour),
			}
			return s.appendAudit(ctx, repos, domain.AuditActor{
				Principal:     domain.Principal{Kind: contract.PrincipalKindService, ID: "credential-reminder"},
				PrincipalKind: contract.PrincipalKindService,
			}, domain.AuditActionCredentialExpiring, nil, domain.TransportInternal, detail)
		}); err != nil {
			return reminded, mapStoreError(err)
		}
		reminded++
	}
	return reminded, nil
}

// authorize resolves the caller and the target Agent. Manage is true for lifecycle mutations;
// list only needs read.
func (s *Service) authorize(ctx context.Context, actor app.Actor, agentID domain.AgentIdentityID, manage bool) (domain.AgentIdentity, error) {
	permission := domain.PermissionAgentsRead
	if manage {
		permission = domain.PermissionAgentsManage
	}
	if actor.Principal.Kind != contract.PrincipalKindUser {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only a human account may manage MCP Agent credentials")
	}
	if !actor.Can(permission) {
		return domain.AgentIdentity{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot manage MCP Agent credentials")
	}
	agent, err := s.agents.GetAgent(ctx, actor, agentID)
	if err != nil {
		return domain.AgentIdentity{}, err
	}
	return agent, nil
}

// loadCredential reads one credential and proves it belongs to the named Agent.
func (s *Service) loadCredential(ctx context.Context, agentID domain.AgentIdentityID, credentialID domain.CredentialID) (domain.AgentCredential, error) {
	if strings.TrimSpace(credentialID) == "" {
		return domain.AgentCredential{}, validationError("credentialId", "a credential id is required")
	}
	record, err := s.store.Credentials().GetCredential(ctx, credentialID)
	if err != nil {
		return domain.AgentCredential{}, mapStoreError(err)
	}
	if record.AgentID != agentID {
		// Do not reveal that a credential exists under another Agent.
		return domain.AgentCredential{}, app.NewAuthError(app.AuthCodeNotFound, "the credential was not found")
	}
	return record, nil
}

// resolveExpiry turns the three declared expiry forms into one exclusive instant.
func (s *Service) resolveExpiry(input app.CredentialCreateInput) (*domain.Timestamp, error) {
	forms := 0
	if input.ExpiresInDays != 0 {
		forms++
	}
	if input.ExpiresAt != nil {
		forms++
	}
	if input.Permanent {
		forms++
	}
	if forms > 1 {
		return nil, validationError("expires", "choose exactly one expiry form")
	}
	now := s.now()
	if input.Permanent {
		return nil, nil
	}
	if input.ExpiresInDays != 0 {
		expiresAt, ok := domain.CredentialExpiryFromDays(input.ExpiresInDays, now)
		if !ok {
			return nil, validationError("expires_in_days", "the expiry preset must be 30, 90, 180 or 365 days")
		}
		return &expiresAt, nil
	}
	if input.ExpiresAt != nil {
		custom := input.ExpiresAt.UTC()
		if !custom.After(now) {
			return nil, validationError("expires_at", "the expiry must be in the future")
		}
		if custom.After(now.Add(10 * 365 * 24 * time.Hour)) {
			return nil, validationError("expires_at", "the expiry is beyond the supported horizon")
		}
		return &custom, nil
	}
	// The contract publishes preset lifetimes; 90 days is the documented default when an
	// operator does not choose one.
	expiresAt, _ := domain.CredentialExpiryFromDays(90, now)
	return &expiresAt, nil
}

// newSecret generates the plaintext and hash-only row for one credential kind.
func (s *Service) newSecret(kind domain.CredentialKind, clientID string, now domain.Timestamp) (string, string, domain.CredentialSecret, error) {
	prefix := credential.PrefixStaticToken
	purpose := domain.CredentialSecretPurposeStaticToken
	if kind == domain.CredentialKindOAuthClient {
		prefix = credential.PrefixClientSecret
		purpose = domain.CredentialSecretPurposeClientSecret
		if clientID == "" {
			var err error
			clientID, err = credential.Generate(credential.PrefixClientID)
			if err != nil {
				return "", "", domain.CredentialSecret{}, fmt.Errorf("generate client id: %w", err)
			}
		}
	}
	value, err := credential.Generate(prefix)
	if err != nil {
		return "", "", domain.CredentialSecret{}, fmt.Errorf("generate credential: %w", err)
	}
	hash := credential.Hash(value)
	return value, clientID, domain.CredentialSecret{
		Hash:        hash,
		Fingerprint: credential.Fingerprint(hash),
		Purpose:     purpose,
		CreatedAt:   now,
	}, nil
}

// appendAudit appends one credential event inside the caller's transaction.
func (s *Service) appendAudit(ctx context.Context, repos persistence.Repositories, actor domain.AuditActor,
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
		return fmt.Errorf("append credential audit event: %w", err)
	}
	return nil
}

// auditActor projects the authenticated caller without copying a credential.
func auditActor(actor app.Actor) domain.AuditActor {
	return domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
}

// agentScopes returns the audit target for an Agent-bound credential.
func agentScopes(agent domain.AgentIdentity) []domain.ResourceScope {
	return []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}}
}

// credentialAuditDetail records stable metadata only. The secret value, its hash and the full
// fingerprint are never included; the short fingerprint is non-reversible display metadata.
func credentialAuditDetail(record domain.AgentCredential, secret domain.CredentialSecret) map[string]any {
	detail := map[string]any{
		"credential_id": record.ID,
		"agent_id":      record.AgentID,
		"kind":          string(record.Kind),
		"status":        string(record.Status),
		"expires_at":    formatOptional(record.ExpiresAt),
	}
	if record.ClientID != "" {
		detail["client_id"] = record.ClientID
	}
	if record.Issuer != "" {
		detail["issuer"] = record.Issuer
	}
	if secret.Fingerprint != "" {
		detail["fingerprint"] = secret.Fingerprint
	}
	return detail
}

// formatOptional renders an optional instant without exposing a zero value as 0001-01-01.
func formatOptional(value *domain.Timestamp) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

// invalidClientError is deliberately identical for every client-credentials failure.
func invalidClientError() error {
	return app.NewAuthError(app.AuthCodeInvalidClient, "the client credentials are not valid")
}

// validationError returns a stable field-level problem.
func validationError(field, detail string) error {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

// mapStoreError maps storage failures onto the stable API vocabulary.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the requested credential was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the request conflicts with the credential state")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the credential is not storable")
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the database is busy; retry the request after the writer releases the lock")
	default:
		return err
	}
}
