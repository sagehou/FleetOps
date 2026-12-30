package agents_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// fakeClock is a deterministic clock for expiry tests.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// stubTaskRevoker records the task-revocation calls RevokeAgent makes.
type stubTaskRevoker struct {
	mu    sync.Mutex
	calls []domain.AgentIdentityID
	err   error
}

// CancelOnPermissionRevocation implements agents.TaskRevoker.
func (s *stubTaskRevoker) CancelOnPermissionRevocation(_ context.Context, agentID domain.AgentIdentityID, _ string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, agentID)
	return 0, s.err
}

// revokedAgents returns a copy of the Agent ids the stub was asked to stop.
func (s *stubTaskRevoker) revokedAgents() []domain.AgentIdentityID {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.AgentIdentityID, len(s.calls))
	copy(out, s.calls)
	return out
}

type fixture struct {
	store  *sqlitestore.Store
	clock  *fakeClock
	agents *agents.Service
	tasks  *stubTaskRevoker
	node   domain.NodeID
	other  domain.NodeID
	actor  app.Actor
	ctx    context.Context
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	clock := newFakeClock()
	tasks := &stubTaskRevoker{}
	service, err := agents.New(agents.Config{Store: store, Clock: clock, TaskRevoker: tasks})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	userID := domain.UserID("11111111-1111-4111-8111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID:          userID,
		Username:    "owner",
		DisplayName: "Owner",
		Status:      persistence.UserStatusActive,
		CreatedAt:   clock.Now(),
		UpdatedAt:   clock.Now(),
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := store.Auth().SetRole(ctx, userID, domain.RoleOwner, userID, clock.Now()); err != nil {
		t.Fatalf("create user role: %v", err)
	}
	if err := store.Auth().SetScopes(ctx, userID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("create user scope: %v", err)
	}
	nodeID := createNode(t, store, clock, "33333333-3333-4333-8333-333333333331", "node-one")
	otherID := createNode(t, store, clock, "33333333-3333-4333-8333-333333333332", "node-two")
	return &fixture{
		store:  store,
		clock:  clock,
		agents: service,
		tasks:  tasks,
		node:   nodeID,
		other:  otherID,
		actor: app.Actor{
			Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: userID, DisplayName: "owner"},
			Role:      domain.RoleOwner,
			Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		},
		ctx: ctx,
	}
}

func createNode(t *testing.T, store *sqlitestore.Store, clock *fakeClock, id, name string) domain.NodeID {
	t.Helper()
	node, err := domain.NewNode(id, name, clock.Now())
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(context.Background(), *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	return id
}

func issue(t *testing.T, f *fixture, key string) app.EnrollmentIssued {
	t.Helper()
	result, err := f.agents.CreateEnrollment(f.ctx, f.actor, app.EnrollmentInput{
		NodeID:           f.node,
		ExpiresInSeconds: 900,
		IdempotencyKey:   key,
		Note:             "rack 4",
	})
	if err != nil {
		t.Fatalf("issue enrollment: %v", err)
	}
	return result.Value
}

func complete(t *testing.T, f *fixture, token string, pair identity.KeyPair) (app.EnrollmentIssued2, error) {
	t.Helper()
	return f.agents.CompleteEnrollment(f.ctx, app.EnrollmentCompletion{
		BootstrapToken:   token,
		PublicKey:        pair.PublicKeyBase64(),
		KeyAlgorithm:     identity.AlgorithmMLDSA65,
		AgentVersion:     "test-1",
		ReportedHostname: "host-one",
		ReportedPlatform: domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
	})
}

func TestEnrollmentIsOneTimeAndActivatesTheNode(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	issued := issue(t, f, "idem-one")
	if len(issued.BootstrapToken) < 32 {
		t.Fatalf("token length = %d, want at least 32", len(issued.BootstrapToken))
	}
	digest := sha256.Sum256([]byte(issued.BootstrapToken))
	stored, err := f.store.Enrollments().FindEnrollmentByTokenHash(f.ctx, hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatalf("find enrollment by hash: %v", err)
	}
	if stored.ID != issued.Enrollment.ID {
		t.Fatalf("stored enrollment = %s, want %s", stored.ID, issued.Enrollment.ID)
	}

	completed, err := complete(t, f, issued.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("complete enrollment: %v", err)
	}
	if completed.Agent.Status() != contract.AgentIdentityStatusActive {
		t.Errorf("agent status = %q, want active", completed.Agent.Status())
	}
	if completed.Agent.PublicKeyFingerprint != pair.Fingerprint {
		t.Errorf("fingerprint = %q, want %q", completed.Agent.PublicKeyFingerprint, pair.Fingerprint)
	}
	if completed.Node.Status() != contract.NodeStatusActive || !completed.Node.AgentRegistered {
		t.Errorf("node = %q registered=%v, want active and registered", completed.Node.Status(), completed.Node.AgentRegistered)
	}

	if _, err := complete(t, f, issued.BootstrapToken, pair); !isAuthCode(err, app.AuthCodeConflict) {
		t.Fatalf("replay error = %v, want conflict", err)
	}
	after, err := f.store.Enrollments().GetEnrollment(f.ctx, issued.Enrollment.ID)
	if err != nil {
		t.Fatalf("read enrollment: %v", err)
	}
	if after.Status() != contract.EnrollmentStatusConsumed {
		t.Errorf("enrollment status = %q, want consumed", after.Status())
	}
}

func TestEnrollmentExpiresAndRevokes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, _ := (identity.MLDSA65Provider{}).Generate()

	expired := issue(t, f, "idem-expire")
	f.clock.Advance(16 * time.Minute)
	if _, err := complete(t, f, expired.BootstrapToken, pair); !isAuthCode(err, app.AuthCodeConflict) {
		t.Fatalf("expired error = %v, want conflict", err)
	}
	record, err := f.store.Enrollments().GetEnrollment(f.ctx, expired.Enrollment.ID)
	if err != nil {
		t.Fatalf("read expired enrollment: %v", err)
	}
	if record.Status() != contract.EnrollmentStatusExpired {
		t.Errorf("expired status = %q, want expired", record.Status())
	}

	revoked := issue(t, f, "idem-revoke")
	if _, err := f.agents.RevokeEnrollment(f.ctx, f.actor, revoked.Enrollment.ID); err != nil {
		t.Fatalf("revoke enrollment: %v", err)
	}
	if _, err := complete(t, f, revoked.BootstrapToken, pair); !isAuthCode(err, app.AuthCodeConflict) {
		t.Fatalf("revoked error = %v, want conflict", err)
	}
	// Revocation is idempotent.
	if _, err := f.agents.RevokeEnrollment(f.ctx, f.actor, revoked.Enrollment.ID); err != nil {
		t.Fatalf("repeat revoke: %v", err)
	}
}

func TestReissueInvalidatesThePreviousToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, _ := (identity.MLDSA65Provider{}).Generate()
	first := issue(t, f, "idem-first")
	second := issue(t, f, "idem-second")
	if _, err := complete(t, f, first.BootstrapToken, pair); !isAuthCode(err, app.AuthCodeConflict) {
		t.Fatalf("old token error = %v, want conflict", err)
	}
	if _, err := complete(t, f, second.BootstrapToken, pair); err != nil {
		t.Fatalf("new token: %v", err)
	}
}

func TestConcurrentConsumptionHasExactlyOneWinner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-concurrent")

	const attempts = 8
	var wg sync.WaitGroup
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := complete(t, f, issued.BootstrapToken, pair)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful consumptions = %d, want exactly 1", successes)
	}
}

func TestTokenIsBoundToItsNode(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-node")
	completed, err := complete(t, f, issued.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if completed.Node.ID != f.node {
		t.Fatalf("completed node = %s, want %s", completed.Node.ID, f.node)
	}
	// There is no node selector in the enrollment payload, so a token cannot be
	// pointed at another node. The other node must remain pending with no identity.
	other, err := f.store.Nodes().GetNode(f.ctx, f.other)
	if err != nil {
		t.Fatalf("read other node: %v", err)
	}
	if other.Status() != contract.NodeStatusPending || other.AgentRegistered {
		t.Errorf("other node = %q registered=%v, want pending and unregistered", other.Status(), other.AgentRegistered)
	}
	active, err := f.store.Agents().HasActiveAgentForNode(f.ctx, f.other)
	if err != nil {
		t.Fatalf("check other node agent: %v", err)
	}
	if active {
		t.Error("other node unexpectedly has an active Agent")
	}
}

func TestRevocationIsImmediateAndAllowsReenrollment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-revoke-agent")
	completed, err := complete(t, f, issued.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	revoked, err := f.agents.RevokeAgent(f.ctx, f.actor, completed.Agent.ID, "operator", "test")
	if err != nil {
		t.Fatalf("revoke agent: %v", err)
	}
	if revoked.Value.Status() != contract.AgentIdentityStatusRevoked {
		t.Fatalf("revoked status = %q", revoked.Value.Status())
	}
	calls := f.tasks.revokedAgents()
	if len(calls) != 1 || calls[0] != completed.Agent.ID {
		t.Fatalf("task revocation calls = %v, want the revoked Agent", calls)
	}
	if _, err := f.store.Agents().GetAgentIdentity(f.ctx, completed.Agent.ID); err != nil {
		t.Fatalf("read revoked identity: %v", err)
	}

	// A new token may be issued because no non-revoked identity remains. It creates a
	// new identity; the old one stays revoked and cannot be reactivated.
	again := issue(t, f, "idem-reenroll")
	recompleted, err := complete(t, f, again.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("re-enroll: %v", err)
	}
	if recompleted.Agent.ID == completed.Agent.ID {
		t.Fatal("re-enrollment reused the revoked identity")
	}
}

func TestCreateEnrollmentIdempotency(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := issue(t, f, "idem-replay")
	second, err := f.agents.CreateEnrollment(f.ctx, f.actor, app.EnrollmentInput{
		NodeID: f.node, ExpiresInSeconds: 900, IdempotencyKey: "idem-replay", Note: "rack 4",
	})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !second.Replayed || second.Value.BootstrapToken != first.BootstrapToken {
		t.Fatalf("replay token or flag mismatch: replayed=%v", second.Replayed)
	}
	if _, err := f.agents.CreateEnrollment(f.ctx, f.actor, app.EnrollmentInput{
		NodeID: f.node, ExpiresInSeconds: 900, IdempotencyKey: "idem-replay", Note: "different",
	}); !isAuthCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("different body error = %v, want idempotency conflict", err)
	}
}

func TestAuthorizationAndInvalidPublicKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	viewer := f.actor
	viewer.Role = domain.RoleViewer
	if _, err := f.agents.CreateEnrollment(f.ctx, viewer, app.EnrollmentInput{
		NodeID: f.node, ExpiresInSeconds: 900, IdempotencyKey: "idem-viewer",
	}); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("viewer issue error = %v, want permission denied", err)
	}
	issued := issue(t, f, "idem-key")
	if _, err := f.agents.CompleteEnrollment(f.ctx, app.EnrollmentCompletion{
		BootstrapToken: issued.BootstrapToken,
		PublicKey:      "not-a-public-key",
		KeyAlgorithm:   identity.AlgorithmMLDSA65,
		AgentVersion:   "test",
	}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("invalid key error = %v, want validation failed", err)
	}
	// A rejected key does not consume the token.
	pair, _ := (identity.MLDSA65Provider{}).Generate()
	if _, err := complete(t, f, issued.BootstrapToken, pair); err != nil {
		t.Fatalf("complete after rejected key: %v", err)
	}
}

// agentActorFor returns the principal the Control Plane derives from a signed Agent request.
func agentActorFor(f *fixture, agent domain.AgentIdentity) app.Actor {
	owning := f.actor.Principal.ID
	return app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: agent.ID, DisplayName: agent.DisplayName},
		OwningUserID: &owning,
		Scopes:       []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}},
		Transport:    domain.TransportAgent,
	}
}

func signedOperation(t *testing.T, key identity.KeyPair, agent domain.AgentIdentity,
	target, operation, planFingerprint string, at time.Time) (identity.SignedAuthorization, []byte, identity.AuthorizationExpectation) {
	t.Helper()
	parametersHash, err := identity.ParametersFingerprint(map[string]string{
		"target": target, "operation": operation,
	})
	if err != nil {
		t.Fatalf("parameters fingerprint: %v", err)
	}
	authorization, err := identity.NewSignedAuthorization(agent.ID, agent.NodeID, target, operation,
		parametersHash, planFingerprint, at)
	if err != nil {
		t.Fatalf("new authorization: %v", err)
	}
	authorization.KeyFingerprint = key.Fingerprint
	signature, err := (identity.Signer{Key: key}).SignAuthorizationAt(authorization, at)
	if err != nil {
		t.Fatalf("sign authorization: %v", err)
	}
	return authorization, signature, identity.AuthorizationExpectation{
		Target: target, Operation: operation, ParametersHash: parametersHash,
		PlanFingerprint: planFingerprint, NodeID: agent.NodeID,
	}
}

func TestKeyRotationOverlapAcceptsOldKeyThenRejectsAfterWindow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	oldKey, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-rotate-overlap")
	completed, err := complete(t, f, issued.BootstrapToken, oldKey)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	newKey, _ := (identity.MLDSA65Provider{}).Generate()
	now := f.clock.Now()
	const idempotencyKey = "rotate-overlap-1"
	proof := identity.NewRotationProof(completed.Agent.ID, completed.Agent.NodeID,
		oldKey.Fingerprint, newKey.PublicKeyBase64(), identity.AlgorithmMLDSA65, idempotencyKey, now)
	signature, err := identity.SignRotation(proof, oldKey, now)
	if err != nil {
		t.Fatalf("sign rotation proof: %v", err)
	}
	rotated, err := f.agents.RotateCredential(f.ctx, agentActorFor(f, completed.Agent), completed.Agent.ID,
		app.CredentialRotation{
			CurrentKeySignature: base64.RawURLEncoding.EncodeToString(signature),
			NewPublicKey:        newKey.PublicKeyBase64(),
			NewKeyAlgorithm:     identity.AlgorithmMLDSA65,
			RequestedRotationAt: now,
			IdempotencyKey:      idempotencyKey,
		})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.Value.SupersededFingerprint != oldKey.Fingerprint {
		t.Fatalf("superseded fingerprint = %q, want %q", rotated.Value.SupersededFingerprint, oldKey.Fingerprint)
	}
	if !rotated.Value.OverlapUntil.Equal(now.Add(agents.DefaultKeyOverlap)) {
		t.Fatalf("overlap until = %v, want %v", rotated.Value.OverlapUntil, now.Add(agents.DefaultKeyOverlap))
	}
	if rotated.Value.Agent.PublicKeyFingerprint != newKey.Fingerprint {
		t.Fatalf("active fingerprint = %q, want %q", rotated.Value.Agent.PublicKeyFingerprint, newKey.Fingerprint)
	}

	// The old key is accepted inside the overlap window.
	inside := now.Add(4 * time.Minute)
	oldAuthorization, oldSignature, expected := signedOperation(t, oldKey, completed.Agent,
		"resource-1", "systemd.restart", "plan-hash", inside)
	f.clock.Advance(4 * time.Minute)
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: oldAuthorization, Signature: oldSignature, Expected: expected,
	}); err != nil {
		t.Fatalf("old key inside overlap: %v", err)
	}

	// A second, distinct authorization proves the old key is rejected once the window closes,
	// even though the authorization itself is still inside its own validity window.
	laterAuthorization, laterSignature, laterExpected := signedOperation(t, oldKey, completed.Agent,
		"resource-2", "systemd.stop", "plan-hash-2", inside)
	f.clock.Advance(time.Minute + time.Second)
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: laterAuthorization, Signature: laterSignature, Expected: laterExpected,
	}); !errors.Is(err, agents.ErrAuthorizationRejected) {
		t.Fatalf("old key after overlap error = %v, want authorization rejected", err)
	}

	// The new key is accepted at the same instant.
	f.clock.Advance(-time.Minute - time.Second)
	newAuthorization, newSignature, newExpected := signedOperation(t, newKey, completed.Agent,
		"resource-3", "systemd.restart", "plan-hash", now.Add(4*time.Minute))
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: newAuthorization, Signature: newSignature, Expected: newExpected,
	}); err != nil {
		t.Fatalf("new key after rotation: %v", err)
	}
}

func TestRotationIdempotencyReplaysAndRejectsADifferentKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	oldKey, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-rotation-replay")
	completed, err := complete(t, f, issued.BootstrapToken, oldKey)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	newKey, _ := (identity.MLDSA65Provider{}).Generate()
	now := f.clock.Now()
	const idempotencyKey = "rotation-replay-1"
	proof := identity.NewRotationProof(completed.Agent.ID, completed.Agent.NodeID,
		oldKey.Fingerprint, newKey.PublicKeyBase64(), identity.AlgorithmMLDSA65, idempotencyKey, now)
	signature, err := identity.SignRotation(proof, oldKey, now)
	if err != nil {
		t.Fatalf("sign rotation: %v", err)
	}
	request := app.CredentialRotation{
		CurrentKeySignature: base64.RawURLEncoding.EncodeToString(signature),
		NewPublicKey:        newKey.PublicKeyBase64(),
		NewKeyAlgorithm:     identity.AlgorithmMLDSA65,
		RequestedRotationAt: now,
		IdempotencyKey:      idempotencyKey,
	}
	first, err := f.agents.RotateCredential(f.ctx, agentActorFor(f, completed.Agent), completed.Agent.ID, request)
	if err != nil {
		t.Fatalf("first rotation: %v", err)
	}
	second, err := f.agents.RotateCredential(f.ctx, agentActorFor(f, completed.Agent), completed.Agent.ID, request)
	if err != nil {
		t.Fatalf("replayed rotation: %v", err)
	}
	if !second.Replayed || !second.Value.OverlapUntil.Equal(first.Value.OverlapUntil) {
		t.Fatalf("replay did not return the accepted rotation: replayed=%v", second.Replayed)
	}

	thirdKey, _ := (identity.MLDSA65Provider{}).Generate()
	thirdProof := identity.NewRotationProof(completed.Agent.ID, completed.Agent.NodeID,
		oldKey.Fingerprint, thirdKey.PublicKeyBase64(), identity.AlgorithmMLDSA65, idempotencyKey, now)
	thirdSignature, err := identity.SignRotation(thirdProof, oldKey, now)
	if err != nil {
		t.Fatalf("sign conflicting rotation: %v", err)
	}
	conflict := request
	conflict.NewPublicKey = thirdKey.PublicKeyBase64()
	conflict.CurrentKeySignature = base64.RawURLEncoding.EncodeToString(thirdSignature)
	if _, err := f.agents.RotateCredential(f.ctx, agentActorFor(f, completed.Agent), completed.Agent.ID, conflict); !isAuthCode(err, app.AuthCodeIdempotencyConflict) {
		t.Fatalf("conflicting rotation error = %v, want idempotency conflict", err)
	}
}

func TestAuthorizationNonceReplayIsRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	key, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-replay-auth")
	completed, err := complete(t, f, issued.BootstrapToken, key)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	authorization, signature, expected := signedOperation(t, key, completed.Agent,
		"resource-1", "systemd.restart", "plan-hash", f.clock.Now())
	request := agents.SignedAuthorizationRequest{Authorization: authorization, Signature: signature, Expected: expected}
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, request); err != nil {
		t.Fatalf("first verification: %v", err)
	}
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, request); !errors.Is(err, agents.ErrAuthorizationRejected) {
		t.Fatalf("replay error = %v, want authorization rejected", err)
	}
}

func TestSignedAuthorizationRejectsExpiredAndTamperedBindings(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	key, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-bindings")
	completed, err := complete(t, f, issued.BootstrapToken, key)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	authorization, signature, expected := signedOperation(t, key, completed.Agent,
		"resource-1", "systemd.restart", "plan-hash", f.clock.Now())
	target := expected
	target.Target = "resource-2"
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: authorization, Signature: signature, Expected: target,
	}); !errors.Is(err, agents.ErrAuthorizationRejected) {
		t.Fatalf("changed target error = %v, want authorization rejected", err)
	}
	parameters := expected
	parameters.ParametersHash = "sha256:changed"
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: authorization, Signature: signature, Expected: parameters,
	}); !errors.Is(err, agents.ErrAuthorizationRejected) {
		t.Fatalf("changed parameters error = %v, want authorization rejected", err)
	}
	f.clock.Advance(identity.MaxAuthorizationValidity + identity.MaxClockSkew + time.Second)
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: authorization, Signature: signature, Expected: expected,
	}); !errors.Is(err, agents.ErrAuthorizationRejected) {
		t.Fatalf("expired authorization error = %v, want authorization rejected", err)
	}
}

func TestRevocationRejectsSignaturesImmediately(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	key, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-revoke-signature")
	completed, err := complete(t, f, issued.BootstrapToken, key)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	authorization, signature, expected := signedOperation(t, key, completed.Agent,
		"resource-1", "systemd.restart", "plan-hash", f.clock.Now())
	if _, err := f.agents.RevokeAgent(f.ctx, f.actor, completed.Agent.ID, "operator", "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := f.agents.VerifySignedAuthorization(f.ctx, agents.SignedAuthorizationRequest{
		Authorization: authorization, Signature: signature, Expected: expected,
	}); !errors.Is(err, agents.ErrAuthorizationRejected) {
		t.Fatalf("revoked authorization error = %v, want authorization rejected", err)
	}
}

func TestKeyEventsAreAuditedWithoutPrivateMaterial(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	oldKey, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-audit")
	completed, err := complete(t, f, issued.BootstrapToken, oldKey)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	newKey, _ := (identity.MLDSA65Provider{}).Generate()
	now := f.clock.Now()
	const idempotencyKey = "rotate-audit-1"
	proof := identity.NewRotationProof(completed.Agent.ID, completed.Agent.NodeID,
		oldKey.Fingerprint, newKey.PublicKeyBase64(), identity.AlgorithmMLDSA65, idempotencyKey, now)
	signature, err := identity.SignRotation(proof, oldKey, now)
	if err != nil {
		t.Fatalf("sign rotation proof: %v", err)
	}
	rotated, err := f.agents.RotateCredential(f.ctx, agentActorFor(f, completed.Agent), completed.Agent.ID,
		app.CredentialRotation{
			CurrentKeySignature: base64.RawURLEncoding.EncodeToString(signature),
			NewPublicKey:        newKey.PublicKeyBase64(),
			NewKeyAlgorithm:     identity.AlgorithmMLDSA65,
			RequestedRotationAt: now,
			IdempotencyKey:      idempotencyKey,
		})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	apiShape, err := json.Marshal(rotated.Value.Agent)
	if err != nil {
		t.Fatalf("marshal agent response shape: %v", err)
	}
	for _, secret := range []string{
		base64.RawURLEncoding.EncodeToString(oldKey.Seed()),
		base64.RawURLEncoding.EncodeToString(newKey.Seed()),
	} {
		if bytes.Contains(apiShape, []byte(secret)) {
			t.Fatal("API response shape contained private key material")
		}
	}
	if _, err := f.agents.RevokeAgent(f.ctx, f.actor, completed.Agent.ID, "operator", "audit"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	rows, err := f.store.Database().Reader().QueryContext(f.ctx,
		`SELECT action, detail FROM audit_events WHERE action IN (?, ?, ?) ORDER BY sequence`,
		domain.AuditActionAgentEnrolled, domain.AuditActionAgentKeyRotated, domain.AuditActionAgentRevoked)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var action, detail string
		if err := rows.Scan(&action, &detail); err != nil {
			t.Fatalf("scan audit: %v", err)
		}
		seen[action] = true
		for _, secret := range []string{
			base64.RawURLEncoding.EncodeToString(oldKey.Seed()),
			base64.RawURLEncoding.EncodeToString(newKey.Seed()),
		} {
			if strings.Contains(detail, secret) {
				t.Fatalf("%s audit detail contained private key material", action)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate audit: %v", err)
	}
	for _, action := range []string{domain.AuditActionAgentEnrolled, domain.AuditActionAgentKeyRotated, domain.AuditActionAgentRevoked} {
		if !seen[action] {
			t.Errorf("audit action %q was not recorded", action)
		}
	}
}

func isAuthCode(err error, code string) bool {
	var authErr *app.AuthError
	if !errors.As(err, &authErr) {
		return false
	}
	return authErr.Code == code
}

// TestSetCapabilitiesGrantsLifecycleAndAudits proves mutating capabilities are an explicit
// operator grant, not something enrollment hands out by default.
func TestSetCapabilitiesGrantsLifecycleAndAudits(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	issued := issue(t, f, "idem-capability")
	completed, err := complete(t, f, issued.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("complete enrollment: %v", err)
	}
	if completed.Agent.Capabilities == nil {
		t.Fatal("enrollment must grant the read-only capability set")
	}
	for _, capability := range completed.Agent.Capabilities {
		if capability.Kind == contract.AgentCapabilityKindDockerLifecycle ||
			capability.Kind == contract.AgentCapabilityKindSystemdLifecycle {
			t.Fatalf("enrollment granted a mutating capability %q", capability.Kind)
		}
	}

	view, err := f.agents.SetCapabilities(f.ctx, f.actor, completed.Agent.ID, []domain.AgentCapability{
		{Kind: contract.AgentCapabilityKindInventory},
		{Kind: contract.AgentCapabilityKindDockerLifecycle},
		{Kind: contract.AgentCapabilityKindSystemdLifecycle},
	})
	if err != nil {
		t.Fatalf("set capabilities: %v", err)
	}
	if len(view.Capabilities) != 3 {
		t.Fatalf("capabilities = %v, want three", view.Capabilities)
	}
	stored, err := f.store.Agents().GetAgentIdentity(f.ctx, completed.Agent.ID)
	if err != nil {
		t.Fatalf("read agent: %v", err)
	}
	foundDocker, foundSystemd := false, false
	for _, capability := range stored.Capabilities {
		foundDocker = foundDocker || capability.Kind == contract.AgentCapabilityKindDockerLifecycle
		foundSystemd = foundSystemd || capability.Kind == contract.AgentCapabilityKindSystemdLifecycle
	}
	if !foundDocker || !foundSystemd {
		t.Fatalf("stored capabilities = %v, want both lifecycle capabilities", stored.Capabilities)
	}

	removed, err := f.agents.SetCapabilities(f.ctx, f.actor, completed.Agent.ID, []domain.AgentCapability{
		{Kind: contract.AgentCapabilityKindInventory},
	})
	if err != nil {
		t.Fatalf("remove capabilities: %v", err)
	}
	if len(removed.Capabilities) != 1 || removed.Capabilities[0].Kind != contract.AgentCapabilityKindInventory {
		t.Fatalf("capabilities after removal = %v", removed.Capabilities)
	}
	events, err := f.store.Audit().ListAuditEvents(f.ctx, persistence.AuditEventFilter{Action: stringPtr(domain.AuditActionAgentGrantsChanged)}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events.Items) < 2 {
		t.Fatalf("grant audit events = %d, want at least two", len(events.Items))
	}
}

// stringPtr returns a pointer to value.
func stringPtr(value string) *string { return &value }

func (*stubTaskRevoker) ChangeGrantsTx(_ context.Context, _ persistence.Repositories, change func() error) (func(), error) {
	return nil, change()
}
