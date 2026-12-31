package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	grantRouteNodeID  = "29000000-0000-4000-8000-000000000101"
	grantRouteUserID  = "29000000-0000-4000-8000-000000000201"
	grantRouteAgentID = "29000000-0000-4000-8000-000000000301"
)

type grantRouteScope struct {
	ScopeType string  `json:"scope_type"`
	ScopeID   *string `json:"scope_id"`
}

type grantRouteUserScopes struct {
	UserID  string            `json:"user_id"`
	Version int64             `json:"version"`
	Scopes  []grantRouteScope `json:"scopes"`
}

type grantRouteAgentGrants struct {
	AgentID             string            `json:"agent_id"`
	Version             int64             `json:"version"`
	Permissions         []string          `json:"permissions"`
	PermissionsExplicit *bool             `json:"permissions_explicit"`
	ScopesExplicit      *bool             `json:"scopes_explicit"`
	Scopes              []grantRouteScope `json:"scopes"`
}

type grantRouteFixture struct {
	server *httpapi.Server
	owner  ownerHTTPState
	store  *sqlitestore.Store
	clock  *fakeClock
	probe  *grantRouteProbe
	config sqlitestore.Config
}

// TestGrantManagementRoutes drives the versioned grant management endpoints through the real
// session middleware, CSRF check and SQLite-backed auth and Agent services.
func TestGrantManagementRoutes(t *testing.T) {
	t.Run("account creation", exerciseInitialGrants)
	t.Run("user scopes", func(t *testing.T) {
		f := newGrantRouteFixture(t)
		cookies := map[string]string{"fleetops_session": f.owner.sessionCookie}
		path := "/api/v1/users/" + grantRouteUserID + "/scopes"
		nodeScope := fmt.Sprintf(`{"scope_type":"node","scope_id":%q}`, grantRouteNodeID)

		initialResult := doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", "")
		if initialResult.status != http.StatusOK {
			t.Fatalf("GET scopes status = %d, want 200 (body %s)", initialResult.status, initialResult.body)
		}
		initial := decodeGrantUserScopes(t, initialResult)
		if initial.UserID != grantRouteUserID {
			t.Fatalf("user_id = %q, want %q", initial.UserID, grantRouteUserID)
		}
		if initial.Version < 1 {
			t.Fatalf("version = %d, want a positive revision", initial.Version)
		}
		assertGrantScopes(t, initial.Scopes, domain.InstanceScope())

		validBody := fmt.Sprintf(`{"expected_version":%d,"scopes":[%s]}`, initial.Version, nodeScope)
		invalidBodies := []struct {
			name string
			key  string
			body string
		}{
			{"null scopes", "user-scope-null-1", fmt.Sprintf(`{"expected_version":%d,"scopes":null}`, initial.Version)},
			{"duplicate scopes", "user-scope-dup-1", fmt.Sprintf(`{"expected_version":%d,"scopes":[%s,%s]}`, initial.Version, nodeScope, nodeScope)},
			{"unknown field", "user-scope-unknown-1", fmt.Sprintf(`{"expected_version":%d,"scopes":[%s],"unexpected":true}`, initial.Version, nodeScope)},
			{"missing expected version", "user-scope-version-1", fmt.Sprintf(`{"scopes":[%s]}`, nodeScope)},
		}
		for _, tc := range invalidBodies {
			t.Run(tc.name, func(t *testing.T) {
				result := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(tc.body),
					cookies, testOrigin, f.owner.csrf, tc.key)
				assertGrantProblem(t, result, http.StatusUnprocessableEntity, app.AuthCodeValidationFailed)
			})
		}
		crossSite := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(validBody),
			cookies, "https://other.test", f.owner.csrf, "wrong-origin")
		assertGrantProblem(t, crossSite, http.StatusForbidden, app.AuthCodePermissionDenied)
		noCSRF := doRequest(t, f.server, http.MethodPatch, path, json.RawMessage(validBody),
			cookies, testOrigin, "")
		assertGrantProblem(t, noCSRF, http.StatusForbidden, app.AuthCodePermissionDenied)
		noKey := doRequest(t, f.server, http.MethodPatch, path, json.RawMessage(validBody),
			cookies, testOrigin, f.owner.csrf)
		assertGrantProblem(t, noKey, http.StatusBadRequest, app.AuthCodeIdempotencyKeyRequired)

		unchangedResult := doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", "")
		if unchangedResult.status != http.StatusOK {
			t.Fatalf("GET scopes after rejected writes = %d (body %s)", unchangedResult.status, unchangedResult.body)
		}
		unchanged := decodeGrantUserScopes(t, unchangedResult)
		if unchanged.Version != initial.Version {
			t.Fatalf("rejected writes changed version from %d to %d", initial.Version, unchanged.Version)
		}
		assertGrantScopes(t, unchanged.Scopes, domain.InstanceScope())

		updateResult := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(validBody),
			cookies, testOrigin, f.owner.csrf, "user-scope-update-1")
		if updateResult.status != http.StatusOK {
			t.Fatalf("PATCH scopes status = %d, want 200 (body %s)", updateResult.status, updateResult.body)
		}
		if updateResult.headers.Get("Idempotency-Replayed") == "true" {
			t.Fatal("first PATCH was marked as a replay")
		}
		updated := decodeGrantUserScopes(t, updateResult)
		if updated.UserID != grantRouteUserID || updated.Version <= initial.Version {
			t.Fatalf("updated user scopes = %+v, want a newer revision for %s", updated, grantRouteUserID)
		}
		assertGrantScopes(t, updated.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})

		replayResult := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(validBody),
			cookies, testOrigin, f.owner.csrf, "user-scope-update-1")
		if replayResult.status != http.StatusOK {
			t.Fatalf("replay status = %d, want 200 (body %s)", replayResult.status, replayResult.body)
		}
		if replayResult.headers.Get("Idempotency-Replayed") != "true" {
			t.Fatalf("replay header = %q, want true", replayResult.headers.Get("Idempotency-Replayed"))
		}
		replayed := decodeGrantUserScopes(t, replayResult)
		if replayed.UserID != updated.UserID || replayed.Version != updated.Version {
			t.Fatalf("replayed snapshot = %+v, want %+v", replayed, updated)
		}
		assertGrantScopes(t, replayed.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})

		keyConflict := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"scopes":[]}`, initial.Version)),
			cookies, testOrigin, f.owner.csrf, "user-scope-update-1")
		assertGrantProblem(t, keyConflict, http.StatusConflict, app.AuthCodeIdempotencyConflict)

		versionConflict := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"scopes":[]}`, initial.Version)),
			cookies, testOrigin, f.owner.csrf, "user-scope-stale-2")
		assertGrantProblem(t, versionConflict, http.StatusConflict, app.AuthCodeConflict)

		clearResult := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"scopes":[]}`, updated.Version)),
			cookies, testOrigin, f.owner.csrf, "user-scope-clear-3")
		if clearResult.status != http.StatusOK {
			t.Fatalf("clear scopes status = %d, want 200 (body %s)", clearResult.status, clearResult.body)
		}
		cleared := decodeGrantUserScopes(t, clearResult)
		if cleared.UserID != grantRouteUserID || cleared.Version <= updated.Version {
			t.Fatalf("cleared user scopes = %+v, want a newer revision", cleared)
		}
		assertGrantScopes(t, cleared.Scopes)

		lateReplay := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(validBody),
			cookies, testOrigin, f.owner.csrf, "user-scope-update-1")
		if lateReplay.status != http.StatusOK || lateReplay.headers.Get("Idempotency-Replayed") != "true" {
			t.Fatalf("late replay = %d %q, want 200 replay (body %s)", lateReplay.status,
				lateReplay.headers.Get("Idempotency-Replayed"), lateReplay.body)
		}
		lateSnapshot := decodeGrantUserScopes(t, lateReplay)
		if lateSnapshot.Version != updated.Version {
			t.Fatalf("late replay version = %d, want original %d", lateSnapshot.Version, updated.Version)
		}
		assertGrantScopes(t, lateSnapshot.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})

		finalResult := doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", "")
		if finalResult.status != http.StatusOK {
			t.Fatalf("GET final scopes status = %d (body %s)", finalResult.status, finalResult.body)
		}
		final := decodeGrantUserScopes(t, finalResult)
		if final.Version != cleared.Version {
			t.Fatalf("GET final version = %d, want %d", final.Version, cleared.Version)
		}
		assertGrantScopes(t, final.Scopes)
	})

	t.Run("agent grants", func(t *testing.T) {
		f := newGrantRouteFixture(t)
		cookies := map[string]string{"fleetops_session": f.owner.sessionCookie}
		path := "/api/v1/agents/" + grantRouteAgentID + "/grants"
		nodeScope := fmt.Sprintf(`{"scope_type":"node","scope_id":%q}`, grantRouteNodeID)

		initialResult := doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", "")
		if initialResult.status != http.StatusOK {
			t.Fatalf("GET grants status = %d, want 200 (body %s)", initialResult.status, initialResult.body)
		}
		initial := decodeGrantAgentGrants(t, initialResult)
		if initial.AgentID != grantRouteAgentID {
			t.Fatalf("agent_id = %q, want %q", initial.AgentID, grantRouteAgentID)
		}
		if initial.Version < 1 {
			t.Fatalf("version = %d, want a positive revision", initial.Version)
		}
		if initial.Permissions == nil || len(initial.Permissions) != 0 {
			t.Fatalf("initial permissions = %v, want an empty array", initial.Permissions)
		}
		if initial.PermissionsExplicit == nil || *initial.PermissionsExplicit {
			t.Fatalf("permissions_explicit = %v, want false", initial.PermissionsExplicit)
		}
		if initial.ScopesExplicit == nil || *initial.ScopesExplicit {
			t.Fatalf("scopes_explicit = %v, want false", initial.ScopesExplicit)
		}
		assertGrantScopes(t, initial.Scopes)

		updateBody := fmt.Sprintf(`{"expected_version":%d,"permissions":["nodes.read","agents.read"],"scopes":[%s]}`,
			initial.Version, nodeScope)
		invalidBodies := []struct {
			name string
			key  string
			body string
		}{
			{"null permissions", "agent-grant-null-perm-1", fmt.Sprintf(`{"expected_version":%d,"permissions":null,"scopes":[%s]}`, initial.Version, nodeScope)},
			{"null scopes", "agent-grant-null-scope-1", fmt.Sprintf(`{"expected_version":%d,"permissions":["nodes.read"],"scopes":null}`, initial.Version)},
			{"duplicate permissions", "agent-grant-dup-perm-1", fmt.Sprintf(`{"expected_version":%d,"permissions":["nodes.read","nodes.read"]}`, initial.Version)},
			{"duplicate scopes", "agent-grant-dup-scope-1", fmt.Sprintf(`{"expected_version":%d,"scopes":[%s,%s]}`, initial.Version, nodeScope, nodeScope)},
			{"unknown field", "agent-grant-unknown-1", fmt.Sprintf(`{"expected_version":%d,"permissions":["nodes.read"],"unexpected":true}`, initial.Version)},
			{"missing expected version", "agent-grant-version-1", `{"permissions":["nodes.read"]}`},
			{"empty change", "agent-grant-empty-1", fmt.Sprintf(`{"expected_version":%d}`, initial.Version)},
		}
		for _, tc := range invalidBodies {
			t.Run(tc.name, func(t *testing.T) {
				result := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(tc.body),
					cookies, testOrigin, f.owner.csrf, tc.key)
				assertGrantProblem(t, result, http.StatusUnprocessableEntity, app.AuthCodeValidationFailed)
			})
		}
		noCSRF := doRequest(t, f.server, http.MethodPatch, path, json.RawMessage(updateBody),
			cookies, testOrigin, "")
		assertGrantProblem(t, noCSRF, http.StatusForbidden, app.AuthCodePermissionDenied)
		noKey := doRequest(t, f.server, http.MethodPatch, path, json.RawMessage(updateBody),
			cookies, testOrigin, f.owner.csrf)
		assertGrantProblem(t, noKey, http.StatusBadRequest, app.AuthCodeIdempotencyKeyRequired)

		unchangedResult := doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", "")
		if unchangedResult.status != http.StatusOK {
			t.Fatalf("GET grants after rejected writes = %d (body %s)", unchangedResult.status, unchangedResult.body)
		}
		unchanged := decodeGrantAgentGrants(t, unchangedResult)
		if unchanged.Version != initial.Version || unchanged.PermissionsExplicit == nil || *unchanged.PermissionsExplicit ||
			unchanged.ScopesExplicit == nil || *unchanged.ScopesExplicit {
			t.Fatalf("rejected writes changed grants: %+v", unchanged)
		}
		if len(unchanged.Permissions) != 0 {
			t.Fatalf("rejected writes changed permissions: %v", unchanged.Permissions)
		}
		assertGrantScopes(t, unchanged.Scopes)

		updateResult := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(updateBody),
			cookies, testOrigin, f.owner.csrf, "agent-grant-update-1")
		if updateResult.status != http.StatusOK {
			t.Fatalf("PATCH grants status = %d, want 200 (body %s)", updateResult.status, updateResult.body)
		}
		if updateResult.headers.Get("Idempotency-Replayed") == "true" {
			t.Fatal("first PATCH was marked as a replay")
		}
		updated := decodeGrantAgentGrants(t, updateResult)
		if updated.AgentID != grantRouteAgentID || updated.Version <= initial.Version {
			t.Fatalf("updated agent grants = %+v, want a newer revision for %s", updated, grantRouteAgentID)
		}
		if updated.PermissionsExplicit == nil || !*updated.PermissionsExplicit {
			t.Fatalf("permissions_explicit = %v, want true", updated.PermissionsExplicit)
		}
		if updated.ScopesExplicit == nil || !*updated.ScopesExplicit {
			t.Fatalf("scopes_explicit = %v, want true", updated.ScopesExplicit)
		}
		assertGrantPermissions(t, updated.Permissions, "agents.read", "nodes.read")
		assertGrantScopes(t, updated.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})

		replayResult := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(updateBody),
			cookies, testOrigin, f.owner.csrf, "agent-grant-update-1")
		if replayResult.status != http.StatusOK {
			t.Fatalf("replay status = %d, want 200 (body %s)", replayResult.status, replayResult.body)
		}
		if replayResult.headers.Get("Idempotency-Replayed") != "true" {
			t.Fatalf("replay header = %q, want true", replayResult.headers.Get("Idempotency-Replayed"))
		}
		replayed := decodeGrantAgentGrants(t, replayResult)
		if replayed.AgentID != updated.AgentID || replayed.Version != updated.Version {
			t.Fatalf("replayed snapshot = %+v, want %+v", replayed, updated)
		}
		assertGrantPermissions(t, replayed.Permissions, "agents.read", "nodes.read")
		assertGrantScopes(t, replayed.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})

		keyConflict := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"permissions":["nodes.read"]}`, initial.Version)),
			cookies, testOrigin, f.owner.csrf, "agent-grant-update-1")
		assertGrantProblem(t, keyConflict, http.StatusConflict, app.AuthCodeIdempotencyConflict)

		versionConflict := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"permissions":["nodes.read"]}`, initial.Version)),
			cookies, testOrigin, f.owner.csrf, "agent-grant-stale-2")
		assertGrantProblem(t, versionConflict, http.StatusConflict, app.AuthCodeConflict)

		clearScopesResult := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"scopes":[]}`, updated.Version)),
			cookies, testOrigin, f.owner.csrf, "agent-grant-clear-scopes-3")
		if clearScopesResult.status != http.StatusOK {
			t.Fatalf("clear scopes status = %d, want 200 (body %s)", clearScopesResult.status, clearScopesResult.body)
		}
		clearedScopes := decodeGrantAgentGrants(t, clearScopesResult)
		if clearedScopes.AgentID != grantRouteAgentID || clearedScopes.Version <= updated.Version {
			t.Fatalf("cleared scope grants = %+v, want a newer revision", clearedScopes)
		}
		if clearedScopes.PermissionsExplicit == nil || !*clearedScopes.PermissionsExplicit ||
			clearedScopes.ScopesExplicit == nil || !*clearedScopes.ScopesExplicit {
			t.Fatalf("partial clear lost explicit markers: %+v", clearedScopes)
		}
		assertGrantPermissions(t, clearedScopes.Permissions, "agents.read", "nodes.read")
		assertGrantScopes(t, clearedScopes.Scopes)

		clearPermissionsResult := doRequestWithKey(t, f.server, http.MethodPatch, path,
			json.RawMessage(fmt.Sprintf(`{"expected_version":%d,"permissions":[]}`, clearedScopes.Version)),
			cookies, testOrigin, f.owner.csrf, "agent-grant-clear-perms-4")
		if clearPermissionsResult.status != http.StatusOK {
			t.Fatalf("clear permissions status = %d, want 200 (body %s)", clearPermissionsResult.status, clearPermissionsResult.body)
		}
		clearedPermissions := decodeGrantAgentGrants(t, clearPermissionsResult)
		if clearedPermissions.AgentID != grantRouteAgentID || clearedPermissions.Version <= clearedScopes.Version {
			t.Fatalf("cleared permission grants = %+v, want a newer revision", clearedPermissions)
		}
		if clearedPermissions.PermissionsExplicit == nil || !*clearedPermissions.PermissionsExplicit ||
			clearedPermissions.ScopesExplicit == nil || !*clearedPermissions.ScopesExplicit {
			t.Fatalf("explicit clears lost markers: %+v", clearedPermissions)
		}
		assertGrantPermissions(t, clearedPermissions.Permissions)
		assertGrantScopes(t, clearedPermissions.Scopes)

		lateReplay := doRequestWithKey(t, f.server, http.MethodPatch, path, json.RawMessage(updateBody),
			cookies, testOrigin, f.owner.csrf, "agent-grant-update-1")
		if lateReplay.status != http.StatusOK || lateReplay.headers.Get("Idempotency-Replayed") != "true" {
			t.Fatalf("late replay = %d %q, want 200 replay (body %s)", lateReplay.status,
				lateReplay.headers.Get("Idempotency-Replayed"), lateReplay.body)
		}
		lateSnapshot := decodeGrantAgentGrants(t, lateReplay)
		if lateSnapshot.Version != updated.Version {
			t.Fatalf("late replay version = %d, want original %d", lateSnapshot.Version, updated.Version)
		}
		assertGrantPermissions(t, lateSnapshot.Permissions, "agents.read", "nodes.read")
		assertGrantScopes(t, lateSnapshot.Scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: grantRouteNodeID})

		finalResult := doRequest(t, f.server, http.MethodGet, path, nil, cookies, "", "")
		if finalResult.status != http.StatusOK {
			t.Fatalf("GET final grants status = %d (body %s)", finalResult.status, finalResult.body)
		}
		final := decodeGrantAgentGrants(t, finalResult)
		if final.Version != clearedPermissions.Version {
			t.Fatalf("GET final version = %d, want %d", final.Version, clearedPermissions.Version)
		}
		if final.PermissionsExplicit == nil || !*final.PermissionsExplicit ||
			final.ScopesExplicit == nil || !*final.ScopesExplicit {
			t.Fatalf("final explicit markers = %+v", final)
		}
		assertGrantPermissions(t, final.Permissions)
		assertGrantScopes(t, final.Scopes)
	})
}

// newGrantRouteFixture wires real auth, Agent and task services over a disposable SQLite store
// and signs in a real Owner session through the existing setup/login REST flow.
func newGrantRouteFixture(t *testing.T) *grantRouteFixture {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	f := &grantRouteFixture{
		clock:  &fakeClock{now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)},
		config: sqlitestore.Config{
			Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
			BackupDirectory:  filepath.Join(directory, "backups"),
			RestoreWorkspace: filepath.Join(directory, "restore"),
		},
	}
	t.Cleanup(func() {
		if f.store != nil {
			_ = f.store.Close()
		}
	})
	f.openStore(t, true)
	service := f.wireServices(t)
	f.owner = setupOwnerHTTP(t, f.server, service, f.clock)
	ownerContext, err := service.Authenticate(ctx, f.owner.sessionCookie, testOrigin)
	if err != nil {
		t.Fatalf("resolve owner session: %v", err)
	}
	now := f.clock.Now()
	node, err := domain.NewNode(grantRouteNodeID, "grant-route-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := node.ApplyTrigger("enrollment_completed", now); err != nil {
		t.Fatalf("activate node: %v", err)
	}
	if err := f.store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if err := f.store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: grantRouteUserID, Username: "grant-route-target", DisplayName: "Grant Route Target",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create target user: %v", err)
	}
	if err := f.store.Auth().SetRole(ctx, grantRouteUserID, domain.RoleViewer, ownerContext.User.ID, now); err != nil {
		t.Fatalf("set target role: %v", err)
	}
	if err := f.store.Auth().SetScopes(ctx, grantRouteUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set target scopes: %v", err)
	}
	identity, err := domain.NewAgentIdentity(grantRouteAgentID, grantRouteNodeID,
		"fingerprint-grant-route", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build agent: %v", err)
	}
	identity.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindInventory}}
	if err := f.store.Agents().CreateAgentIdentity(ctx, *identity, ownerContext.User.ID); err != nil {
		t.Fatalf("create agent: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", now); err != nil {
		t.Fatalf("activate agent: %v", err)
	}
	if err := f.store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("update agent: %v", err)
	}
	return f
}

func (f *grantRouteFixture) openStore(t *testing.T, migrate bool) {
	t.Helper()
	store, err := sqlitestore.New(context.Background(), f.config)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if migrate {
		if _, err := store.Migrate(context.Background()); err != nil {
			_ = store.Close()
			t.Fatalf("migrate: %v", err)
		}
	}
	f.store = store
}

func (f *grantRouteFixture) wireServices(t *testing.T) *authsvc.Service {
	t.Helper()
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: f.store, Clock: f.clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	probe := &grantRouteProbe{AuditTxRecorder: audit}
	if f.probe != nil {
		probe.published = f.probe.published
		probe.observed = f.probe.observed
	}
	engine, err := tasks.New(tasks.Config{
		Store: f.store, Clock: f.clock, AuditTx: probe, Tx: f.store, ReadTx: f.store,
		Events: probe, Transitions: probe,
	})
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	service, err := authsvc.New(f.store, authsvc.Config{
		SessionPolicy:     domain.DefaultSessionPolicy(),
		Clock:             f.clock,
		Hasher:            auth.PasswordHasher{Memory: 64, Time: 1, Threads: 1, KeyLen: 16, SaltLen: 8},
		Logger:            slog.New(slog.DiscardHandler),
		Audit:             audit,
		ChangeGrantsTx:    engine.ChangeGrantsTx,
		RevokeUserTasksTx: engine.RevokeUserTasksTx,
	})
	if err != nil {
		t.Fatalf("build auth service: %v", err)
	}
	agentService, err := agents.New(agents.Config{Store: f.store, Clock: f.clock, TaskRevoker: engine})
	if err != nil {
		t.Fatalf("build agent service: %v", err)
	}
	handler, err := httpapi.New(service, service, service, httpapi.Config{
		PublicOrigin: testOrigin,
		Logger:       slog.New(slog.DiscardHandler),
		Agents:       agentService,
		Denials:      service,
	})
	if err != nil {
		t.Fatalf("build HTTP server: %v", err)
	}
	f.server, f.probe = handler, probe
	return service
}

// restart closes the SQLite database and rebuilds every service over the same file.
func (f *grantRouteFixture) restart(t *testing.T) {
	t.Helper()
	if err := f.store.Close(); err != nil {
		t.Fatalf("close store for restart: %v", err)
	}
	f.store = nil
	f.openStore(t, false)
	f.wireServices(t)
}

func loginGrantRouteManager(t *testing.T, f *grantRouteFixture, username string) (string, ownerHTTPState) {
	t.Helper()
	ownerCookies := map[string]string{"fleetops_session": f.owner.sessionCookie}
	created := doRequestWithKey(t, f.server, http.MethodPost, "/api/v1/users", generated.UserCreate{
		Username: username, DisplayName: username, Role: generated.UserRoleOwner,
		Scopes: []generated.ResourceScope{{ScopeType: generated.ScopeTypeInstance}},
	}, ownerCookies, testOrigin, f.owner.csrf, "create-"+username)
	if created.status != http.StatusCreated {
		t.Fatalf("create manager %s = %d", username, created.status)
	}
	account := decodeResponse[generated.UserCreated](t, created)
	if account.TemporaryPassword == nil || *account.TemporaryPassword == "" {
		t.Fatalf("create manager %s returned no temporary credential", username)
	}
	login := doRequest(t, f.server, http.MethodPost, "/api/v1/auth/login", generated.LoginRequest{
		Username: stringPointer(username), Password: *account.TemporaryPassword,
	}, nil, testOrigin, "")
	if login.status != http.StatusOK {
		t.Fatalf("manager %s login = %d", username, login.status)
	}
	challenge := decodeResponse[generated.LoginResult](t, login)
	if challenge.NextStep != generated.MFANextStepMFAEnroll || challenge.TOTPSecret == nil {
		t.Fatalf("manager %s did not receive MFA enrollment", username)
	}
	mfaCookie := login.cookie("fleetops_mfa")
	if mfaCookie == nil {
		t.Fatalf("manager %s login returned no MFA cookie", username)
	}
	code, err := auth.TOTPCode(*challenge.TOTPSecret, auth.TOTPStep(f.clock.Now()))
	if err != nil {
		t.Fatalf("manager %s TOTPCode: %v", username, err)
	}
	enrolled := doRequest(t, f.server, http.MethodPost, "/api/v1/auth/mfa/enroll/complete",
		generated.MFAEnrollCompleteRequest{ChallengeID: challenge.ChallengeID, Code: code},
		map[string]string{"fleetops_mfa": mfaCookie.Value}, testOrigin, "")
	if enrolled.status != http.StatusOK {
		t.Fatalf("manager %s enrollment = %d", username, enrolled.status)
	}
	sessionCookie := enrolled.cookie("fleetops_session")
	if sessionCookie == nil {
		t.Fatalf("manager %s enrollment returned no session cookie", username)
	}
	enrollment := decodeResponse[generated.MFAEnrollCompleteResult](t, enrolled)
	return string(account.User.ID), ownerHTTPState{
		sessionCookie: sessionCookie.Value,
		csrf:          enrollment.Session.CsrfToken,
	}
}

func demoteGrantRouteManager(t *testing.T, f *grantRouteFixture, userID string) {
	t.Helper()
	viewer := generated.UserRoleViewer
	result := doRequest(t, f.server, http.MethodPatch, "/api/v1/users/"+userID, generated.UserPatch{Role: &viewer},
		map[string]string{"fleetops_session": f.owner.sessionCookie}, testOrigin, f.owner.csrf)
	if result.status != http.StatusOK {
		t.Fatalf("demote manager = %d: %s", result.status, result.body)
	}
	updated := decodeResponse[generated.User](t, result)
	if string(updated.ID) != userID || updated.Role != generated.UserRoleViewer {
		t.Fatalf("demoted manager = %+v, want viewer", updated)
	}
}

func grantTotalAudits(t *testing.T, f *grantRouteFixture) int {
	t.Helper()
	var count int
	if err := f.store.Database().Reader().QueryRowContext(context.Background(),
		`SELECT count(*) FROM audit_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func grantDenialAudits(t *testing.T, f *grantRouteFixture) int {
	t.Helper()
	var count int
	if err := f.store.Database().Reader().QueryRowContext(context.Background(),
		`SELECT count(*) FROM audit_events WHERE action = ? AND json_extract(detail, '$.reason') = ?`,
		domain.AuditActionAuthorizationDenied, "http_403").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func decodeGrantUserScopes(t *testing.T, result httpResult) grantRouteUserScopes {
	t.Helper()
	if result.status >= 300 {
		t.Fatalf("unexpected status %d: %s", result.status, result.body)
	}
	var value grantRouteUserScopes
	if err := json.Unmarshal(result.body, &value); err != nil {
		t.Fatalf("decode user scopes %q: %v", result.body, err)
	}
	return value
}

func decodeGrantAgentGrants(t *testing.T, result httpResult) grantRouteAgentGrants {
	t.Helper()
	if result.status >= 300 {
		t.Fatalf("unexpected status %d: %s", result.status, result.body)
	}
	var value grantRouteAgentGrants
	if err := json.Unmarshal(result.body, &value); err != nil {
		t.Fatalf("decode agent grants %q: %v", result.body, err)
	}
	return value
}

func assertGrantProblem(t *testing.T, result httpResult, status int, code string) {
	t.Helper()
	if result.status != status {
		t.Fatalf("status = %d, want %d (body %s)", result.status, status, result.body)
	}
	if got := problemCode(t, result); got != code {
		t.Fatalf("problem code = %q, want %q (body %s)", got, code, result.body)
	}
}

func assertGrantScopes(t *testing.T, got []grantRouteScope, want ...domain.ResourceScope) {
	t.Helper()
	if got == nil {
		t.Fatal("scopes is null or missing")
	}
	if len(got) != len(want) {
		t.Fatalf("scopes = %+v, want %+v", got, want)
	}
	for i, expected := range want {
		if got[i].ScopeType != string(expected.Type) {
			t.Fatalf("scope[%d].scope_type = %q, want %q", i, got[i].ScopeType, expected.Type)
		}
		if expected.ID == "" {
			if got[i].ScopeID != nil {
				t.Fatalf("scope[%d].scope_id = %q, want omitted", i, *got[i].ScopeID)
			}
			continue
		}
		if got[i].ScopeID == nil || *got[i].ScopeID != expected.ID {
			t.Fatalf("scope[%d].scope_id = %v, want %q", i, got[i].ScopeID, expected.ID)
		}
	}
}

func assertGrantPermissions(t *testing.T, got []string, want ...string) {
	t.Helper()
	if got == nil {
		t.Fatal("permissions is null or missing")
	}
	if len(got) != len(want) {
		t.Fatalf("permissions = %v, want %v", got, want)
	}
	counts := make(map[string]int, len(want))
	for _, permission := range want {
		counts[permission]++
	}
	for _, permission := range got {
		if counts[permission] == 0 {
			t.Fatalf("permissions = %v, want %v", got, want)
		}
		counts[permission]--
	}
}

func exerciseInitialGrants(t *testing.T) {
	f := newGrantRouteFixture(t)
	const path = "/api/v1/users"
	const prefix = `{"username":"restricted","display_name":"Restricted","role":"viewer",`
	for _, fields := range []string{
		`"scopes":null}`,
		`"scopes":[],"sc\u006fpes":[]}`,
		`"Scopes":[]}`,
		`"scopes":[{"scope_type":"instance","scope_type":"instance"}]}`,
		`"scopes":[{"scope_type":"instance","scope_id":""}]}`,
		`"scopes":[{"scope_type":"node","scope_id":"bad-id"}]}`,
		`"scopes":[]} {}`,
		`"scopes":[]}}`,
	} {
		req := httptest.NewRequest(http.MethodPost, testServerURL+path, strings.NewReader(prefix+fields))
		req.Host = "fleetops.test"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("X-CSRF-Token", f.owner.csrf)
		req.Header.Set("Idempotency-Key", "restricted-create")
		req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: f.owner.sessionCookie})
		rec := httptest.NewRecorder()
		f.server.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid grant %s returned %d", fields, rec.Code)
		}
	}
	cookies := map[string]string{"fleetops_session": f.owner.sessionCookie}
	created := doRequestWithKey(t, f.server, http.MethodPost, path, generated.UserCreate{
		Username: "restricted", DisplayName: "Restricted", Role: generated.UserRoleViewer,
		Scopes: []generated.ResourceScope{},
	}, cookies, testOrigin, f.owner.csrf, "restricted-create")
	if created.status != http.StatusCreated {
		t.Fatalf("create restricted account returned %d", created.status)
	}
	user := decodeResponse[generated.UserCreated](t, created).User
	read := doRequest(t, f.server, http.MethodGet, path+"/"+string(user.ID)+"/scopes", nil, cookies, "", "")
	assertGrantScopes(t, decodeGrantUserScopes(t, read).Scopes)
}
