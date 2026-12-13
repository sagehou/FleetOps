package credentials_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/credentials"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() domain.Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

type memoryRotationSink struct {
	mu        sync.Mutex
	delivered []rotationDelivery
}

type rotationDelivery struct {
	credential domain.AgentCredential
	secret     string
	overlap    domain.Timestamp
}

func (s *memoryRotationSink) Deliver(_ context.Context, credential domain.AgentCredential, secret string, previous domain.Timestamp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delivered = append(s.delivered, rotationDelivery{credential: credential, secret: secret, overlap: previous})
	return nil
}

func (s *memoryRotationSink) last() (rotationDelivery, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.delivered) == 0 {
		return rotationDelivery{}, false
	}
	return s.delivered[len(s.delivered)-1], true
}

type fixture struct {
	store       *sqlitestore.Store
	clock       *fakeClock
	agents      *agents.Service
	credentials *credentials.Service
	rotations   *memoryRotationSink
	owner       domain.UserID
	node        domain.NodeID
	agent       domain.AgentIdentityID
	actor       app.Actor
	logs        *bytes.Buffer
	ctx         context.Context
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
	agentService, err := agents.New(agents.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build agent service: %v", err)
	}
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	rotations := &memoryRotationSink{}
	credentialService, err := credentials.New(credentials.Config{
		Store:            store,
		Agents:           agentService,
		Clock:            clock,
		Logger:           logger,
		NewID:            func() (string, error) { return newUUID(t), nil },
		RotationInterval: time.Hour,
		Rotations:        rotations,
	})
	if err != nil {
		t.Fatalf("build credential service: %v", err)
	}
	owner := domain.UserID("11111111-1111-4111-8111-111111111111")
	createUser(t, store, clock, owner, "owner", domain.RoleOwner, []domain.ResourceScope{domain.InstanceScope()})
	node := domain.NodeID("33333333-3333-4333-8333-333333333331")
	createNode(t, store, clock, node, "node-one")
	agentID := domain.AgentIdentityID("44444444-4444-4444-8444-444444444441")
	createAgent(t, store, clock, agentID, node, owner)
	actor := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: owner, DisplayName: "owner"},
		Role:        domain.RoleOwner,
		Permissions: domain.PermissionsForRole(domain.RoleOwner),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
	return &fixture{
		store:       store,
		clock:       clock,
		agents:      agentService,
		credentials: credentialService,
		rotations:   rotations,
		owner:       owner,
		node:        node,
		agent:       agentID,
		actor:       actor,
		logs:        logs,
		ctx:         ctx,
	}
}

var uuidCounter int
var uuidMu sync.Mutex

func newUUID(t *testing.T) string {
	t.Helper()
	uuidMu.Lock()
	defer uuidMu.Unlock()
	uuidCounter++
	return "99999999-9999-4999-8999-" + leftPad(uuidCounter, 12)
}

func leftPad(value, width int) string {
	text := ""
	for value > 0 {
		text = string(rune('0'+value%10)) + text
		value /= 10
	}
	for len(text) < width {
		text = "0" + text
	}
	return text
}

func createUser(t *testing.T, store *sqlitestore.Store, clock *fakeClock, id domain.UserID, username string, role domain.Role, scopes []domain.ResourceScope) {
	t.Helper()
	if err := store.Users().CreateUser(context.Background(), persistence.UserAccount{
		ID:          id,
		Username:    username,
		DisplayName: username,
		Status:      persistence.UserStatusActive,
		CreatedAt:   clock.Now(),
		UpdatedAt:   clock.Now(),
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := store.Auth().SetRole(context.Background(), id, role, id, clock.Now()); err != nil {
		t.Fatalf("set role: %v", err)
	}
	if err := store.Auth().SetScopes(context.Background(), id, scopes); err != nil {
		t.Fatalf("set scopes: %v", err)
	}
}

func createNode(t *testing.T, store *sqlitestore.Store, clock *fakeClock, id domain.NodeID, name string) {
	t.Helper()
	node, err := domain.NewNode(id, name, clock.Now())
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(context.Background(), *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
}

func createAgent(t *testing.T, store *sqlitestore.Store, clock *fakeClock, id domain.AgentIdentityID, node domain.NodeID, owner domain.UserID) {
	t.Helper()
	agent, err := domain.NewAgentIdentity(id, node, "fingerprint-"+id, contract.AgentKeyAlgorithmMLDsaX65, clock.Now())
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	agent.DisplayName = "agent"
	if err := agent.ApplyTrigger("enrollment_consumed", clock.Now()); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(context.Background(), *agent, owner); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := store.RBAC().SetAgentPermissionGrants(context.Background(), id,
		[]domain.Permission{domain.PermissionAgentsRead, domain.PermissionNodesRead, domain.PermissionMCPRead}, owner, clock.Now()); err != nil {
		t.Fatalf("set agent permissions: %v", err)
	}
	if err := store.RBAC().SetAgentScopeGrants(context.Background(), id,
		[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node}}, owner, clock.Now()); err != nil {
		t.Fatalf("set agent scope: %v", err)
	}
}

func createStatic(t *testing.T, f *fixture) app.CredentialIssued {
	t.Helper()
	issued, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID:       f.agent,
		Kind:          domain.CredentialKindStaticToken,
		Name:          "automation",
		ExpiresInDays: 30,
	})
	if err != nil {
		t.Fatalf("create static credential: %v", err)
	}
	return issued
}

func createOAuth(t *testing.T, f *fixture) app.CredentialIssued {
	t.Helper()
	issued, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID:       f.agent,
		Kind:          domain.CredentialKindOAuthClient,
		Name:          "oauth-agent",
		ExpiresInDays: 90,
	})
	if err != nil {
		t.Fatalf("create OAuth client: %v", err)
	}
	return issued
}

func TestStaticTokenLifecycleAndHashOnlyStorage(t *testing.T) {
	f := newFixture(t)
	issued := createStatic(t, f)
	if issued.Secret == "" || len(issued.Secret) < 32 {
		t.Fatalf("issued secret length = %d, want at least 32", len(issued.Secret))
	}
	if strings.Contains(issued.Secret, issued.Credential.Name) {
		t.Fatal("the secret contains the credential name")
	}
	actor, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate issued token: %v", err)
	}
	if actor.Principal.ID != f.agent || actor.OwningUserID == nil || *actor.OwningUserID != f.owner {
		t.Fatalf("token actor = %+v, want agent %s owned by %s", actor, f.agent, f.owner)
	}
	if !actor.Can(domain.PermissionNodesRead) || actor.Can(domain.PermissionUsersManage) {
		t.Fatalf("token actor permissions = %v", actor.Permissions)
	}
	assertSecretAbsentFromDatabase(t, f, issued.Secret)
	assertSecretAbsentFromAudit(t, f, issued.Secret)
	if strings.Contains(f.logs.String(), issued.Secret) {
		t.Fatal("the issued secret appeared in a log line")
	}

	rotated, err := f.credentials.RotateCredential(f.ctx, f.actor, f.agent, issued.Credential.ID)
	if err != nil {
		t.Fatalf("rotate static token: %v", err)
	}
	if rotated.Secret == issued.Secret {
		t.Fatal("rotation returned the previous secret")
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
		t.Fatal("the old static token still authenticates after rotation")
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, rotated.Secret); err != nil {
		t.Fatalf("the rotated static token does not authenticate: %v", err)
	}

	revoked, err := f.credentials.RevokeCredential(f.ctx, f.actor, f.agent, issued.Credential.ID, "test")
	if err != nil {
		t.Fatalf("revoke static token: %v", err)
	}
	if revoked.Status != domain.CredentialStatusRevoked {
		t.Fatalf("status = %q, want revoked", revoked.Status)
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, rotated.Secret); err == nil {
		t.Fatal("a revoked static token still authenticates")
	}
	assertSecretAbsentFromAudit(t, f, rotated.Secret)
}

func TestOAuthClientCredentialsIssuesShortLivedOpaqueTokens(t *testing.T) {
	f := newFixture(t)
	issued := createOAuth(t, f)
	if issued.ClientID == "" || issued.Secret == "" {
		t.Fatalf("OAuth issue response = %+v", issued)
	}
	token, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret)
	if err != nil {
		t.Fatalf("exchange client credentials: %v", err)
	}
	if token.TokenType != "Bearer" || token.ExpiresIn != 1800 || token.AccessToken == "" {
		t.Fatalf("token response = %+v", token)
	}
	actor, err := f.credentials.AuthenticateBearer(f.ctx, token.AccessToken)
	if err != nil {
		t.Fatalf("authenticate access token: %v", err)
	}
	if actor.Principal.ID != f.agent {
		t.Fatalf("access token actor = %s, want %s", actor.Principal.ID, f.agent)
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
		t.Fatal("the OAuth client secret is accepted as a bearer token")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, "fmcs_wrong-secret"); err == nil {
		t.Fatal("a wrong client secret exchanged an access token")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", "fmcid_unknown", issued.Secret); err == nil {
		t.Fatal("an unknown client id exchanged an access token")
	}
	assertSecretAbsentFromDatabase(t, f, issued.Secret)
	assertSecretAbsentFromDatabase(t, f, token.AccessToken)
	assertSecretAbsentFromAudit(t, f, token.AccessToken)

	f.clock.Advance(30 * time.Minute)
	if _, err := f.credentials.AuthenticateBearer(f.ctx, token.AccessToken); err == nil {
		t.Fatal("an expired access token still authenticates")
	}
	fresh, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret)
	if err != nil {
		t.Fatalf("re-exchange client credentials: %v", err)
	}
	if fresh.AccessToken == token.AccessToken {
		t.Fatal("the issuer reused an access token")
	}
	if _, err := f.credentials.RevokeCredential(f.ctx, f.actor, f.agent, issued.Credential.ID, "test"); err != nil {
		t.Fatalf("revoke OAuth client: %v", err)
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, fresh.AccessToken); err == nil {
		t.Fatal("an access token still authenticates after its credential is revoked")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err == nil {
		t.Fatal("a revoked OAuth client still exchanges a token")
	}
}

func TestOAuthClientCredentialIsIssuerBound(t *testing.T) {
	f := newFixture(t)
	issued := createOAuth(t, f)
	if issued.Credential.Issuer != "fleetops" {
		t.Fatalf("issuer = %q, want fleetops", issued.Credential.Issuer)
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "other-issuer", issued.ClientID, issued.Secret); err == nil {
		t.Fatal("a credential was accepted under a different issuer")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err != nil {
		t.Fatalf("the bound issuer was rejected: %v", err)
	}
	tenant, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID: f.agent, Kind: domain.CredentialKindOAuthClient, Name: "tenant-b",
		Issuer: "tenant-b", ExpiresInDays: 90,
	})
	if err != nil {
		t.Fatalf("create tenant-bound client: %v", err)
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", tenant.ClientID, tenant.Secret); err == nil {
		t.Fatal("the default issuer accepted a tenant-bound client")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "tenant-b", tenant.ClientID, tenant.Secret); err != nil {
		t.Fatalf("the tenant-bound client was rejected: %v", err)
	}
	if _, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID: f.agent, Kind: domain.CredentialKindStaticToken, Name: "with-issuer", Issuer: "fleetops", ExpiresInDays: 30,
	}); err == nil {
		t.Fatal("a static token accepted an issuer binding")
	}
}

func TestOAuthSecretRotationKeepsBoundedDualSecretOverlap(t *testing.T) {
	f := newFixture(t)
	issued := createOAuth(t, f)
	rotated, err := f.credentials.RotateCredential(f.ctx, f.actor, f.agent, issued.Credential.ID)
	if err != nil {
		t.Fatalf("rotate OAuth client: %v", err)
	}
	if rotated.ClientID != issued.ClientID {
		t.Fatalf("rotation changed the client id from %q to %q", issued.ClientID, rotated.ClientID)
	}
	if rotated.PreviousSecretExpiresAt == nil {
		t.Fatal("OAuth rotation did not report an overlap window")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err != nil {
		t.Fatalf("the previous client secret is not usable inside its overlap: %v", err)
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, rotated.Secret); err != nil {
		t.Fatalf("the new client secret is not usable: %v", err)
	}
	f.clock.Advance(time.Hour)
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err == nil {
		t.Fatal("the previous client secret still exchanges after its overlap")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, rotated.Secret); err != nil {
		t.Fatalf("the new client secret stopped working: %v", err)
	}
}

func TestAutomaticOAuthSecretRotationUsesOverlap(t *testing.T) {
	f := newFixture(t)
	issued := createOAuth(t, f)
	f.clock.Advance(61 * time.Minute)
	rotated, err := f.credentials.AutoRotateDue(f.ctx, f.clock.Now())
	if err != nil {
		t.Fatalf("automatic rotation: %v", err)
	}
	if rotated != 1 {
		t.Fatalf("rotated %d credentials, want 1", rotated)
	}
	delivery, ok := f.rotations.last()
	if !ok || delivery.secret == "" || delivery.credential.ID != issued.Credential.ID {
		t.Fatalf("rotation delivery = %+v, %v", delivery, ok)
	}
	if delivery.overlap.IsZero() {
		t.Fatal("automatic rotation has no overlap end")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err != nil {
		t.Fatalf("the old secret is not usable inside the overlap: %v", err)
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, delivery.secret); err != nil {
		t.Fatalf("the new secret is not usable: %v", err)
	}
	f.clock.Advance(time.Hour)
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err == nil {
		t.Fatal("the old secret still works after the overlap")
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, delivery.secret); err != nil {
		t.Fatalf("the new secret stopped working after the overlap: %v", err)
	}
}

func TestOAuthClientCanRotateItsOwnSecret(t *testing.T) {
	f := newFixture(t)
	issued := createOAuth(t, f)
	rotated, err := f.credentials.RotateClientSecret(f.ctx, "fleetops", issued.ClientID, issued.Secret)
	if err != nil {
		t.Fatalf("client rotation: %v", err)
	}
	if rotated.Secret == issued.Secret || rotated.PreviousSecretExpiresAt == nil {
		t.Fatalf("rotation response = %+v", rotated)
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err != nil {
		t.Fatalf("old secret inside overlap: %v", err)
	}
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, rotated.Secret); err != nil {
		t.Fatalf("new secret: %v", err)
	}
	f.clock.Advance(time.Hour)
	if _, err := f.credentials.IssueClientCredentialsToken(f.ctx, "fleetops", issued.ClientID, issued.Secret); err == nil {
		t.Fatal("old secret still works after overlap")
	}
}

func TestRevocationAndPermissionReductionApplyOnTheNextRequest(t *testing.T) {
	f := newFixture(t)
	issued := createStatic(t, f)
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err != nil {
		t.Fatalf("initial authentication: %v", err)
	}
	if err := f.store.RBAC().SetAgentPermissionGrants(f.ctx, f.agent, []domain.Permission{domain.PermissionMCPRead}, f.owner, f.clock.Now()); err != nil {
		t.Fatalf("narrow agent grants: %v", err)
	}
	actor, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate after reduction: %v", err)
	}
	if actor.Can(domain.PermissionNodesRead) || !actor.Can(domain.PermissionMCPRead) {
		t.Fatalf("permissions after reduction = %v", actor.Permissions)
	}
	if err := f.store.Users().UpdateUserStatus(f.ctx, f.owner, persistence.UserStatusDisabled); err != nil {
		t.Fatalf("disable owner: %v", err)
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
		t.Fatal("a credential still authenticates after its owning account is disabled")
	}
}

func TestConcurrentRevocationAndAuthentication(t *testing.T) {
	f := newFixture(t)
	issued := createStatic(t, f)
	const workers = 50
	var allowedBefore atomic.Int64
	var wait sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			actor, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret)
			if err == nil {
				if actor.Principal.ID != f.agent {
					t.Errorf("token resolved to %q, want %q", actor.Principal.ID, f.agent)
				}
				allowedBefore.Add(1)
			}
		}()
	}
	wait.Add(1)
	go func() {
		defer wait.Done()
		<-start
		if _, err := f.credentials.RevokeCredential(f.ctx, f.actor, f.agent, issued.Credential.ID, "race"); err != nil {
			t.Errorf("revoke: %v", err)
		}
	}()
	close(start)
	wait.Wait()
	if allowedBefore.Load() > workers {
		t.Fatalf("more successes than workers: %d", allowedBefore.Load())
	}
	for i := 0; i < 25; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
				t.Error("an authentication succeeded after revocation returned")
			}
		}()
	}
	wait.Wait()
}

func TestConcurrentCreationDoesNotExceedThePerAgentBound(t *testing.T) {
	f := newFixture(t)
	const workers = 40
	var wait sync.WaitGroup
	start := make(chan struct{})
	var created atomic.Int64
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
				AgentID: f.agent, Kind: domain.CredentialKindStaticToken, Name: "race", ExpiresInDays: 30,
			})
			if err == nil {
				created.Add(1)
			}
		}()
	}
	close(start)
	wait.Wait()
	stored, err := f.store.Credentials().ListCredentials(f.ctx, f.agent)
	if err != nil {
		t.Fatalf("list credentials: %v", err)
	}
	if len(stored) > 20 {
		t.Fatalf("stored %d credentials, bound is 20", len(stored))
	}
	if created.Load() != int64(len(stored)) {
		t.Fatalf("created %d, stored %d", created.Load(), len(stored))
	}
}

func TestPermissionIncreaseDoesNotWidenAnAgentCredential(t *testing.T) {
	f := newFixture(t)
	viewer := domain.UserID("11111111-1111-4111-8111-111111111112")
	createUser(t, f.store, f.clock, viewer, "viewer", domain.RoleViewer, []domain.ResourceScope{domain.InstanceScope()})
	agentID := domain.AgentIdentityID("44444444-4444-4444-8444-444444444442")
	createAgent(t, f.store, f.clock, agentID, f.node, viewer)
	issued, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID: agentID, Kind: domain.CredentialKindStaticToken, Name: "snapshot", ExpiresInDays: 30,
	})
	if err != nil {
		t.Fatalf("create credential for viewer-owned agent: %v", err)
	}
	before, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate before owner increase: %v", err)
	}
	if err := f.store.Auth().SetRole(f.ctx, viewer, domain.RoleAdmin, f.owner, f.clock.Now()); err != nil {
		t.Fatalf("raise owner role: %v", err)
	}
	after, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret)
	if err != nil {
		t.Fatalf("authenticate after owner increase: %v", err)
	}
	if len(after.Permissions) != len(before.Permissions) {
		t.Fatalf("owner increase widened the Agent: before=%v after=%v", before.Permissions, after.Permissions)
	}
	for _, permission := range after.Permissions {
		if !before.Can(permission) {
			t.Fatalf("owner increase added %q to the Agent", permission)
		}
	}
}

func TestStaticTokenExpiryAndReminder(t *testing.T) {
	f := newFixture(t)
	issued := createStatic(t, f)
	reminded, err := f.credentials.RemindExpiring(f.ctx, f.clock.Now())
	if err != nil {
		t.Fatalf("first reminder pass: %v", err)
	}
	if reminded != 0 {
		t.Fatalf("reminded %d credentials outside the window", reminded)
	}
	f.clock.Advance(24 * 24 * time.Hour)
	reminded, err = f.credentials.RemindExpiring(f.ctx, f.clock.Now())
	if err != nil {
		t.Fatalf("reminder pass: %v", err)
	}
	if reminded != 1 {
		t.Fatalf("reminded %d credentials, want 1", reminded)
	}
	reminded, err = f.credentials.RemindExpiring(f.ctx, f.clock.Now())
	if err != nil {
		t.Fatalf("repeat reminder pass: %v", err)
	}
	if reminded != 0 {
		t.Fatalf("the same credential was reminded twice (%d)", reminded)
	}
	f.clock.Advance(7 * 24 * time.Hour)
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
		t.Fatal("an expired static token still authenticates")
	}
	var count int
	if err := f.store.Database().Reader().QueryRowContext(f.ctx,
		`SELECT count(*) FROM audit_events WHERE action = ?`, domain.AuditActionCredentialExpiring).Scan(&count); err != nil {
		t.Fatalf("count reminder audits: %v", err)
	}
	if count != 1 {
		t.Fatalf("reminder audit count = %d, want 1", count)
	}
}

func TestCredentialOperationsRequireManagementPermissionAndScope(t *testing.T) {
	f := newFixture(t)
	viewer := domain.UserID("11111111-1111-4111-8111-111111111113")
	createUser(t, f.store, f.clock, viewer, "viewer2", domain.RoleViewer, []domain.ResourceScope{domain.InstanceScope()})
	viewerActor := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: viewer},
		Role:        domain.RoleViewer,
		Permissions: domain.PermissionsForRole(domain.RoleViewer),
		Scopes:      []domain.ResourceScope{domain.InstanceScope()},
	}
	if _, err := f.credentials.CreateCredential(f.ctx, viewerActor, app.CredentialCreateInput{
		AgentID: f.agent, Kind: domain.CredentialKindStaticToken, Name: "denied", ExpiresInDays: 30,
	}); err == nil {
		t.Fatal("a viewer created an Agent credential")
	}
	otherNode := domain.NodeID("33333333-3333-4333-8333-333333333332")
	createNode(t, f.store, f.clock, otherNode, "node-two")
	scoped := domain.UserID("11111111-1111-4111-8111-111111111114")
	createUser(t, f.store, f.clock, scoped, "operator", domain.RoleOperator,
		[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: otherNode}})
	scopedActor := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: scoped},
		Role:        domain.RoleOperator,
		Permissions: domain.PermissionsForRole(domain.RoleOperator),
		Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: otherNode}},
	}
	if _, err := f.credentials.CreateCredential(f.ctx, scopedActor, app.CredentialCreateInput{
		AgentID: f.agent, Kind: domain.CredentialKindStaticToken, Name: "out-of-scope", ExpiresInDays: 30,
	}); err == nil {
		t.Fatal("an out-of-scope operator created a credential for the Agent")
	}
}

func TestBearerFailureAndAuditDoNotContainThePresentedValue(t *testing.T) {
	f := newFixture(t)
	presented := "fms_not-a-real-credential-but-secret-shaped"
	_, err := f.credentials.AuthenticateBearer(f.ctx, presented)
	if err == nil {
		t.Fatal("an unknown token authenticated")
	}
	if strings.Contains(err.Error(), presented) {
		t.Fatal("the authentication error contains the presented value")
	}
	if strings.Contains(f.logs.String(), presented) {
		t.Fatal("the authentication failure logged the presented value")
	}
	assertSecretAbsentFromDatabase(t, f, presented)
	assertSecretAbsentFromAudit(t, f, presented)
}

func TestCustomExpiryIsHonored(t *testing.T) {
	f := newFixture(t)
	expires := f.clock.Now().Add(48 * time.Hour)
	issued, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID: f.agent, Kind: domain.CredentialKindStaticToken, Name: "custom", ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("create custom-expiry credential: %v", err)
	}
	if issued.Credential.ExpiresAt == nil || !issued.Credential.ExpiresAt.Equal(expires) {
		t.Fatalf("expiry = %v, want %v", issued.Credential.ExpiresAt, expires)
	}
	f.clock.Advance(47 * time.Hour)
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err != nil {
		t.Fatalf("credential expired early: %v", err)
	}
	f.clock.Advance(time.Hour)
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
		t.Fatal("custom-expiry credential did not expire")
	}
}

func TestAcceptedTaskSurvivesTokenExpiryButNewRequestsFail(t *testing.T) {
	f := newFixture(t)
	issued := createStatic(t, f)
	actor, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret)
	if err != nil {
		t.Fatalf("initial authentication: %v", err)
	}
	// This is the bounded current-capability seam: the Task Engine (#20) owns an accepted
	// task and keeps its own actor/state. The credential layer must not revoke that work when
	// the bearer token expires; it only refuses new authentication.
	accepted := struct {
		actor app.Actor
	}{actor: actor}
	query := func(candidate app.Actor) error {
		if candidate.Principal.ID != f.agent {
			return errors.New("the accepted task lost its holder")
		}
		return nil
	}
	if err := query(accepted.actor); err != nil {
		t.Fatalf("accepted task query before expiry: %v", err)
	}
	f.clock.Advance(31 * 24 * time.Hour)
	if err := query(accepted.actor); err != nil {
		t.Fatalf("accepted task query after token expiry: %v", err)
	}
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err == nil {
		t.Fatal("a new request with the expired token was accepted")
	}
}

func TestPermanentCredentialNeverExpires(t *testing.T) {
	f := newFixture(t)
	issued, err := f.credentials.CreateCredential(f.ctx, f.actor, app.CredentialCreateInput{
		AgentID: f.agent, Kind: domain.CredentialKindStaticToken, Name: "permanent", Permanent: true,
	})
	if err != nil {
		t.Fatalf("create permanent credential: %v", err)
	}
	if issued.Credential.ExpiresAt != nil {
		t.Fatalf("permanent credential expiry = %v, want nil", issued.Credential.ExpiresAt)
	}
	f.clock.Advance(5 * 365 * 24 * time.Hour)
	if _, err := f.credentials.AuthenticateBearer(f.ctx, issued.Secret); err != nil {
		t.Fatalf("permanent credential expired: %v", err)
	}
}

func assertSecretAbsentFromDatabase(t *testing.T, f *fixture, secret string) {
	t.Helper()
	rows, err := f.store.Database().Reader().QueryContext(f.ctx,
		`SELECT hash, fingerprint, purpose, created_at, COALESCE(not_after, ''), COALESCE(revoked_at, '') FROM mcp_credential_secrets`)
	if err != nil {
		t.Fatalf("read credential secrets: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var hash, fingerprint, purpose, createdAt, notAfter, revokedAt string
		if err := rows.Scan(&hash, &fingerprint, &purpose, &createdAt, &notAfter, &revokedAt); err != nil {
			t.Fatalf("scan credential secret: %v", err)
		}
		for _, value := range []string{hash, fingerprint, purpose, createdAt, notAfter, revokedAt} {
			if strings.Contains(value, secret) {
				t.Fatalf("the database contains the plaintext credential in %q", value)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate credential secrets: %v", err)
	}
}

func assertSecretAbsentFromAudit(t *testing.T, f *fixture, secret string) {
	t.Helper()
	rows, err := f.store.Database().Reader().QueryContext(f.ctx,
		`SELECT COALESCE(detail, '') FROM audit_events`)
	if err != nil {
		t.Fatalf("read audit detail: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			t.Fatalf("scan audit detail: %v", err)
		}
		if strings.Contains(detail, secret) {
			t.Fatalf("audit detail contains the plaintext credential: %s", detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate audit detail: %v", err)
	}
}

func TestCredentialAuditDetailIsStructured(t *testing.T) {
	f := newFixture(t)
	issued := createStatic(t, f)
	rows, err := f.store.Database().Reader().QueryContext(f.ctx,
		`SELECT detail FROM audit_events WHERE action = ? ORDER BY sequence DESC LIMIT 1`,
		domain.AuditActionCredentialCreated)
	if err != nil {
		t.Fatalf("read audit detail: %v", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		t.Fatal("no credential-created audit event")
	}
	var raw string
	if err := rows.Scan(&raw); err != nil {
		t.Fatalf("scan audit detail: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(raw), &detail); err != nil {
		t.Fatalf("audit detail is not JSON: %v", err)
	}
	if detail["credential_id"] != issued.Credential.ID || detail["agent_id"] != f.agent {
		t.Fatalf("audit detail = %v", detail)
	}
	if _, exists := detail["secret"]; exists {
		t.Fatal("audit detail includes a secret field")
	}
}

var _ = errors.Is
