package agents_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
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

type fixture struct {
	store  *sqlitestore.Store
	clock  *fakeClock
	agents *agents.Service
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
	service, err := agents.New(agents.Config{Store: store, Clock: clock})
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

func TestRotateCredentialFailsClosedUntilThirty(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	pair, _ := (identity.MLDSA65Provider{}).Generate()
	issued := issue(t, f, "idem-rotate")
	completed, err := complete(t, f, issued.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	_, err = f.agents.RotateCredential(f.ctx, f.actor, completed.Agent.ID, app.CredentialRotation{})
	if !isAuthCode(err, app.AuthCodeDependencyUnavailable) {
		t.Fatalf("rotate error = %v, want dependency unavailable", err)
	}
}

func isAuthCode(err error, code string) bool {
	var authErr *app.AuthError
	if !errors.As(err, &authErr) {
		return false
	}
	return authErr.Code == code
}
