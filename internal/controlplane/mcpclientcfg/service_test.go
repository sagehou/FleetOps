package mcpclientcfg_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpclientcfg"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcpclient"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	ownerID   = domain.UserID("c1111111-1111-4111-8111-111111111111")
	otherID   = domain.UserID("c2222222-2222-4222-8222-222222222222")
	contractV = "2026-07-28"
	nextV     = "2026-08-01"
)

// testStore opens a migrated store with two accounts.
func testStore(t *testing.T) *sqlitestore.Store {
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
		t.Fatalf("migrate: %v", err)
	}
	for id, username := range map[domain.UserID]string{ownerID: "owner", otherID: "other"} {
		if err := store.Users().CreateUser(ctx, persistence.UserAccount{ID: id, Username: username}); err != nil {
			t.Fatalf("create user %s: %v", username, err)
		}
	}
	return store
}

// testActor builds a human actor holding the MCP read permission.
func testActor(id domain.UserID) app.Actor {
	return app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: id},
		Permissions: []domain.Permission{domain.PermissionMCPRead},
	}
}

// denialLog captures the refusal audit events the service records.
type denialLog struct {
	reasons []string
	err     error
}

// RecordDenial implements app.DenialRecorder.
func (d *denialLog) RecordDenial(_ context.Context, _ app.Actor, _ []domain.ResourceScope, reason string) error {
	d.reasons = append(d.reasons, reason)
	return d.err
}

// testService builds the service against one store and contract.
func testService(t *testing.T, store *sqlitestore.Store, denials app.DenialRecorder, version string) *mcpclientcfg.Service {
	t.Helper()
	identifiers := 0
	service, err := mcpclientcfg.New(mcpclientcfg.Config{
		Store: store,
		Contract: mcpclientcfg.Contract{
			Endpoint: "https://fleetops.example.test/mcp",
			Issuer:   "https://fleetops.example.test",
			Version:  version,
			Scopes:   []string{"mcp.read", "nodes.read"},
		},
		Denials: denials,
		Now:     func() time.Time { return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC) },
		NewID: func() (string, error) {
			identifiers++
			return fmt.Sprintf("c3333333-3333-4333-8333-%012d", identifiers), nil
		},
	})
	if err != nil {
		t.Fatalf("build the service: %v", err)
	}
	return service
}

// upsertOne saves one configuration.
func upsertOne(t *testing.T, service *mcpclientcfg.Service, actor app.Actor, alias, profile string) app.MCPClientConfigView {
	t.Helper()
	view, err := service.Upsert(context.Background(), actor, app.MCPClientConfigInput{
		Alias:         alias,
		Profile:       profile,
		AuthKind:      string(mcpclient.AuthStaticToken),
		CredentialRef: "automation",
		Scopes:        []string{"mcp.read", "nodes.read"},
	})
	if err != nil {
		t.Fatalf("upsert %s: %v", alias, err)
	}
	return view
}

// TestUpsertRendersEverySupportedProfileWithoutSecrets proves every profile can be saved and that
// neither the template nor the stored record carries a credential.
func TestUpsertRendersEverySupportedProfileWithoutSecrets(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	actor := testActor(ownerID)
	for _, profile := range mcpclient.Profiles() {
		view := upsertOne(t, service, actor, "prod", string(profile.ID))
		if view.Snippet == "" {
			t.Fatalf("profile %s produced an empty snippet", profile.ID)
		}
		if secret := mcpclient.FindSecretMaterial(view.Snippet); secret != "" {
			t.Fatalf("profile %s produced secret material %q", profile.ID, secret)
		}
		if !strings.Contains(view.Snippet, "https://fleetops.example.test/mcp") {
			t.Fatalf("profile %s lost the endpoint:\n%s", profile.ID, view.Snippet)
		}
		if view.Status.Freshness != string(mcpclient.FreshnessCurrent) {
			t.Fatalf("profile %s freshness = %q", profile.ID, view.Status.Freshness)
		}
		if view.Config.ContractVersion != contractV {
			t.Fatalf("profile %s recorded version %q", profile.ID, view.Config.ContractVersion)
		}
		for _, value := range []string{view.Config.CredentialRef, view.Table, view.SecretRef} {
			if secret := mcpclient.FindSecretMaterial(value); secret != "" {
				t.Fatalf("profile %s stored secret material %q", profile.ID, secret)
			}
		}
	}
}

// TestListIsOwnerScoped proves one account never sees another account's saved configurations.
func TestListIsOwnerScoped(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	upsertOne(t, service, testActor(ownerID), "prod", string(mcpclient.ProfileCursor))
	upsertOne(t, service, testActor(otherID), "staging", string(mcpclient.ProfileCodex))

	own, err := service.List(context.Background(), testActor(ownerID))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(own) != 1 || own[0].Config.Alias != "prod" {
		t.Fatalf("owner list = %+v", own)
	}
	other, err := service.List(context.Background(), testActor(otherID))
	if err != nil {
		t.Fatalf("list other: %v", err)
	}
	if len(other) != 1 || other[0].Config.Alias != "staging" {
		t.Fatalf("other list = %+v", other)
	}
}

// TestCrossUserAccessIsForbiddenAndAudited proves another account's alias returns 403 and a durable
// `authz.denied` reason, for both a read and a delete.
func TestCrossUserAccessIsForbiddenAndAudited(t *testing.T) {
	store := testStore(t)
	denials := &denialLog{}
	service := testService(t, store, denials, contractV)
	upsertOne(t, service, testActor(ownerID), "prod", string(mcpclient.ProfileCursor))

	if _, err := service.Get(context.Background(), testActor(otherID), ownerID, "prod"); err == nil {
		t.Fatal("another account read the configuration")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("cross-user read error = %v, want permission_denied", err)
	}
	if err := service.Delete(context.Background(), testActor(otherID), ownerID, "prod"); err == nil {
		t.Fatal("another account deleted the configuration")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("cross-user delete error = %v, want permission_denied", err)
	}
	if len(denials.reasons) != 2 || denials.reasons[0] != "cross_user_config" {
		t.Fatalf("denial reasons = %v", denials.reasons)
	}
	// The record is still there for its owner.
	view, err := service.Get(context.Background(), testActor(ownerID), ownerID, "prod")
	if err != nil || view.Config.Alias != "prod" {
		t.Fatalf("owner read after the refusal = %+v, err = %v", view, err)
	}
}

// TestUnauthorizedPrincipalsAreRefused proves an Agent and an account without `mcp.read` are both
// refused before any record is read.
func TestUnauthorizedPrincipalsAreRefused(t *testing.T) {
	store := testStore(t)
	denials := &denialLog{}
	service := testService(t, store, denials, contractV)
	agent := app.Actor{Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		Permissions: []domain.Permission{domain.PermissionMCPRead}}
	if _, err := service.List(context.Background(), agent); err == nil {
		t.Fatal("an Agent actor listed client configurations")
	}
	viewer := app.Actor{Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: ownerID}}
	if _, err := service.List(context.Background(), viewer); err == nil {
		t.Fatal("an account without mcp.read listed client configurations")
	}
	if len(denials.reasons) != 2 || denials.reasons[0] != "agent_principal_refused" ||
		denials.reasons[1] != "permission_not_granted" {
		t.Fatalf("denial reasons = %v", denials.reasons)
	}
}

// TestUpdateReportsStalenessAndReupsertBecomesCurrent proves the freshness workflow end to end.
func TestUpdateReportsStalenessAndReupsertBecomesCurrent(t *testing.T) {
	store := testStore(t)
	first := testService(t, store, &denialLog{}, contractV)
	upsertOne(t, first, testActor(ownerID), "prod", string(mcpclient.ProfileCursor))

	newer := testService(t, store, &denialLog{}, nextV)
	views, err := newer.List(context.Background(), testActor(ownerID))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(views) != 1 || views[0].Status.Freshness != string(mcpclient.FreshnessStaleVersion) {
		t.Fatalf("stale view = %+v", views)
	}
	if !views[0].Status.NeedsUpdate {
		t.Fatal("a stale configuration did not need an update")
	}
	if views[0].Status.CurrentVersion != nextV || views[0].Status.InstalledVersion != contractV {
		t.Fatalf("status versions = %q -> %q", views[0].Status.InstalledVersion, views[0].Status.CurrentVersion)
	}
	updated, err := newer.Upsert(context.Background(), testActor(ownerID), app.MCPClientConfigInput{
		Alias:         "prod",
		Profile:       string(mcpclient.ProfileCursor),
		AuthKind:      string(mcpclient.AuthStaticToken),
		CredentialRef: "automation",
		Scopes:        []string{"mcp.read", "nodes.read"},
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Status.Freshness != string(mcpclient.FreshnessCurrent) || updated.Config.ContractVersion != nextV {
		t.Fatalf("updated view = %+v", updated)
	}
}

// TestUpsertRejectsInvalidInputs proves the validation that keeps a record renderable.
func TestUpsertRejectsInvalidInputs(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	actor := testActor(ownerID)
	cases := []app.MCPClientConfigInput{
		{Alias: "PROD", Profile: string(mcpclient.ProfileCursor), AuthKind: string(mcpclient.AuthStaticToken)},
		{Alias: "prod", Profile: "unknown", AuthKind: string(mcpclient.AuthStaticToken)},
		{Alias: "prod", Profile: string(mcpclient.ProfileCursor), AuthKind: "password"},
		{Alias: "prod", Profile: string(mcpclient.ProfileCursor), AuthKind: string(mcpclient.AuthOAuthClient)},
		{Alias: "prod", Profile: string(mcpclient.ProfileCursor), AuthKind: string(mcpclient.AuthStaticToken), Endpoint: "http://remote.example.test/mcp"},
		{Alias: "prod", Profile: string(mcpclient.ProfileCursor), AuthKind: string(mcpclient.AuthStaticToken), Scopes: []string{"mcp read"}},
	}
	for index, input := range cases {
		if _, err := service.Upsert(context.Background(), actor, input); err == nil {
			t.Fatalf("input %d was accepted", index)
		}
	}
}

// TestGetMissingRecordIsNotFound proves an unknown alias is a clean not_found.
func TestGetMissingRecordIsNotFound(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	_, err := service.Get(context.Background(), testActor(ownerID), ownerID, "prod")
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Code != app.AuthCodeNotFound {
		t.Fatalf("error = %v, want not_found", err)
	}
}

// TestProfilesMatchesTheGeneratorCatalogue proves the Web/CLI selector is the same catalogue the
// generator uses.
func TestProfilesMatchesTheGeneratorCatalogue(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	profiles, err := service.Profiles(context.Background(), testActor(ownerID))
	if err != nil {
		t.Fatalf("profiles: %v", err)
	}
	catalogue := mcpclient.Profiles()
	if len(profiles) != len(catalogue) {
		t.Fatalf("profiles = %d, catalogue = %d", len(profiles), len(catalogue))
	}
	for index := range profiles {
		if profiles[index].ID != string(catalogue[index].ID) {
			t.Fatalf("profile %d = %q, want %q", index, profiles[index].ID, catalogue[index].ID)
		}
	}
}

// TestWebAndCLIShareOneGeneration proves the server template is byte-identical to the generator the
// CLI installs, so the two entry points cannot drift.
func TestWebAndCLIShareOneGeneration(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	view := upsertOne(t, service, testActor(ownerID), "prod", string(mcpclient.ProfileCodex))
	artifact, err := mcpclient.Generate(mcpclient.Target{
		Alias:           "prod",
		Profile:         mcpclient.ProfileCodex,
		Endpoint:        "https://fleetops.example.test/mcp",
		Issuer:          "https://fleetops.example.test",
		Auth:            mcpclient.AuthStaticToken,
		CredentialRef:   "automation",
		Scopes:          []string{"nodes.read", "mcp.read"},
		ContractVersion: contractV,
	})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if view.Snippet != artifact.Snippet {
		t.Fatalf("the Web template differs from the CLI generator:\nweb:\n%s\ncli:\n%s", view.Snippet, artifact.Snippet)
	}
}

// TestEndpointsDefaultsAndErrors proves an empty endpoint uses the contract and an invalid contract
// is refused at construction.
func TestEndpointDefaultsAndConstructorValidation(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	view, err := service.Upsert(context.Background(), testActor(ownerID), app.MCPClientConfigInput{
		Alias:    "prod",
		Profile:  string(mcpclient.ProfileCursor),
		AuthKind: string(mcpclient.AuthStaticToken),
	})
	if err != nil {
		t.Fatalf("upsert without an endpoint: %v", err)
	}
	if view.Config.Endpoint != "https://fleetops.example.test/mcp" {
		t.Fatalf("endpoint = %q", view.Config.Endpoint)
	}
	if len(view.Config.Scopes) != 2 {
		t.Fatalf("scopes = %v, want the contract set", view.Config.Scopes)
	}
	if _, err := mcpclientcfg.New(mcpclientcfg.Config{
		Store:    store,
		Contract: mcpclientcfg.Contract{Endpoint: "http://remote.example.test/mcp", Version: contractV, Scopes: []string{"mcp.read"}},
	}); err == nil {
		t.Fatal("an insecure contract endpoint was accepted")
	}
	if _, err := mcpclientcfg.New(mcpclientcfg.Config{
		Store:    store,
		Contract: mcpclientcfg.Contract{Endpoint: "https://fleetops.example.test/mcp", Version: contractV},
	}); err == nil {
		t.Fatal("a contract without scopes was accepted")
	}
}

// TestDeleteIsOwnerScoped proves a delete removes only the owner's record.
func TestDeleteIsOwnerScoped(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	upsertOne(t, service, testActor(ownerID), "prod", string(mcpclient.ProfileCursor))
	if err := service.Delete(context.Background(), testActor(ownerID), ownerID, "prod"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if views, err := service.List(context.Background(), testActor(ownerID)); err != nil || len(views) != 0 {
		t.Fatalf("list after delete = %+v, err = %v", views, err)
	}
	if err := service.Delete(context.Background(), testActor(ownerID), ownerID, "prod"); err == nil {
		t.Fatal("a second delete succeeded")
	} else if authErr, ok := app.AsAuthError(err); !ok || authErr.Code != app.AuthCodeNotFound {
		t.Fatalf("second delete error = %v, want not_found", err)
	}
}

// TestRecordIsStoredWithoutSecrets proves the persisted row has no secret-shaped value.
func TestRecordIsStoredWithoutSecrets(t *testing.T) {
	store := testStore(t)
	service := testService(t, store, &denialLog{}, contractV)
	upsertOne(t, service, testActor(ownerID), "prod", string(mcpclient.ProfileCursor))
	record, err := store.MCPClientConfigs().GetMCPClientConfig(context.Background(), ownerID, "prod")
	if err != nil {
		t.Fatalf("read the record: %v", err)
	}
	for _, value := range append([]string{record.Alias, record.Profile, record.Endpoint, record.CredentialRef,
		record.ContractVersion}, record.Scopes...) {
		if secret := mcpclient.FindSecretMaterial(value); secret != "" {
			t.Fatalf("the stored record contains secret material %q", secret)
		}
	}
}
