package authsvc_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestProfilePreferencesAcrossRestart(t *testing.T) {
	ctx := context.Background()
	service, store, clock := newService(t)
	owner, _ := setupOwner(t, service, clock)
	actor := app.AuthContext{User: owner.User}.Actor(domain.TransportWeb)
	if got, err := service.ResolveLocale(ctx, actor); err != nil || got != "en-US" {
		t.Fatalf("fallback = %q, %v", got, err)
	}
	actor.AcceptedLocales = []string{"fr-FR", "zh-CN"}
	if got, err := service.ResolveLocale(ctx, actor); err != nil || got != "zh-CN" {
		t.Fatalf("accepted = %q, %v", got, err)
	}
	initial, err := service.UpdatePreferences(ctx, actor, domain.PreferencePatch{})
	if err != nil || initial.Preferences.UpdatedAt != nil || !initial.MFAEnrolled || initial.UserID != owner.User.ID {
		t.Fatalf("unexpected empty patch result: %v", err)
	}
	locale, zone, format := "en-US", "Asia/Shanghai", "h24"
	results := make(chan error, 3)
	for _, patch := range []domain.PreferencePatch{{Locale: &locale}, {TimeZone: &zone}, {TimeFormat: &format}} {
		go func(p domain.PreferencePatch) {
			_, err := service.UpdatePreferences(ctx, actor, p)
			results <- err
		}(patch)
	}
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	path := store.Path()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             path,
		BackupDirectory:  filepath.Join(filepath.Dir(path), "backups"),
		RestoreWorkspace: filepath.Join(filepath.Dir(path), "restore"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	next, err := authsvc.New(reopened, authsvc.Config{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := next.GetProfile(ctx, actor)
	p := loaded.Preferences
	if err != nil || p.Locale.String() != locale || !p.LocaleExplicitlySet || p.TimeZone.String() != zone || p.TimeFormat != format || p.UpdatedAt == nil {
		t.Fatalf("saved preferences = %+v, %v", p, err)
	}
	if got, err := next.ResolveLocale(ctx, actor); err != nil || got != locale {
		t.Fatalf("saved locale = %q, %v", got, err)
	}
	auto := "auto"
	updated, err := next.UpdatePreferences(ctx, actor, domain.PreferencePatch{Locale: &auto})
	if err != nil || updated.Preferences.LocaleExplicitlySet || updated.Preferences.TimeZone.String() != zone || updated.Preferences.TimeFormat != format {
		t.Fatalf("reset locale: %v", err)
	}
	if got, err := next.ResolveLocale(ctx, actor); err != nil || got != "zh-CN" {
		t.Fatalf("reset locale = %q, %v", got, err)
	}
}

func TestProfileRejectsInvalidPatchAtomically(t *testing.T) {
	ctx := context.Background()
	service, _, clock := newService(t)
	owner, _ := setupOwner(t, service, clock)
	actor := app.AuthContext{User: owner.User}.Actor(domain.TransportWeb)
	good, bad, unknown, local, empty := "zh-CN", "invalid-private-value", "Mars/Olympus", "Local", ""
	for _, patch := range []domain.PreferencePatch{
		{Locale: &bad}, {Locale: &empty}, {Locale: &good, TimeZone: &unknown},
		{Locale: &good, TimeZone: &local}, {Locale: &good, TimeFormat: &bad},
	} {
		_, err := service.UpdatePreferences(ctx, actor, patch)
		failure, ok := app.AsAuthError(err)
		if !ok || failure.Code != app.AuthCodeValidationFailed || failure.InvalidParamCode != "unsupported_value" ||
			strings.Contains(failure.Detail, bad) || strings.Contains(failure.Detail, unknown) {
			t.Fatalf("unsafe or missing validation error: %v", err)
		}
	}
	got, err := service.GetProfile(ctx, actor)
	if err != nil || got.Preferences.UpdatedAt != nil || !got.Preferences.Locale.IsAuto() {
		t.Fatalf("invalid patch persisted: %v", err)
	}
}

func TestProfileAuthorizationRechecksAccount(t *testing.T) {
	ctx := context.Background()
	service, store, clock := newService(t)
	_, secret := setupOwner(t, service, clock)
	owner := contextFor(loginWithTOTP(t, service, clock, secret))
	_, session := createUser(t, service, clock, owner, "profile-admin", domain.RoleAdmin)
	admin := contextFor(session).Actor(domain.TransportWeb)
	_, other := createUser(t, service, clock, owner, "profile-reader", domain.RoleOperator)
	reader := contextFor(other).Actor(domain.TransportWeb)
	locale := "zh-CN"
	if _, err := service.UpdatePreferences(ctx, reader, domain.PreferencePatch{Locale: &locale}); err != nil {
		t.Fatal(err)
	}
	checkDenied := func(actor app.Actor, id string) {
		t.Helper()
		got, err := service.GetProfileFor(ctx, actor, id)
		if authErrorCode(t, err) != app.AuthCodePermissionDenied || got.UserID != "" {
			t.Fatalf("expected denial, got %v", err)
		}
	}
	for _, actor := range []app.Actor{admin, owner.Actor(domain.TransportREST)} {
		got, err := service.GetProfileFor(ctx, actor, other.User.ID)
		if err != nil || got.UserID != other.User.ID || got.Preferences.Locale.String() != locale {
			t.Fatalf("scoped profile read: %v", err)
		}
		self, err := service.GetProfile(ctx, actor)
		if err != nil || !self.Preferences.Locale.IsAuto() {
			t.Fatalf("cross-account write: %v", err)
		}
	}
	checkDenied(reader, owner.User.ID)
	var count int
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM audit_events WHERE action = ? AND json_extract(detail, '$.reason') = 'profile_access_denied'",
		domain.AuditActionAuthorizationDenied).Scan(&count); err != nil || count != 1 {
		t.Fatalf("denial audit count = %d, %v", count, err)
	}
	checkDenied(admin, "missing")
	narrow := admin
	narrow.Scopes = []domain.ResourceScope{}
	checkDenied(narrow, other.User.ID)
	narrow = admin
	narrow.Permissions = []domain.Permission{}
	checkDenied(narrow, other.User.ID)
	forged := admin
	forged.Principal = reader.Principal
	checkDenied(forged, owner.User.ID)
	for _, kind := range []domain.PrincipalKind{domain.PrincipalKindService, domain.PrincipalKindAgent} {
		nonhuman := reader
		nonhuman.Principal.Kind = kind
		checkDenied(nonhuman, other.User.ID)
		if kind == domain.PrincipalKindAgent {
			nonhuman.OwningUserID = &other.User.ID
			checkDenied(nonhuman, other.User.ID)
		}
	}
	operator := domain.RoleOperator
	if _, err := service.UpdateUser(ctx, owner, session.User.ID, app.UserPatchInput{Role: &operator}); err != nil {
		t.Fatal(err)
	}
	checkDenied(admin, other.User.ID)
	disabled := domain.UserStatusDisabled
	if _, err := service.UpdateUser(ctx, owner, other.User.ID, app.UserPatchInput{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	checkDenied(reader, other.User.ID)
	if _, err := service.UpdatePreferences(ctx, reader, domain.PreferencePatch{}); authErrorCode(t, err) != app.AuthCodePermissionDenied {
		t.Fatal(err)
	}
}

type profileAudit struct {
	fail  bool
	event domain.AuditEvent
}

func (a *profileAudit) RecordTx(ctx context.Context, repos persistence.Repositories, event domain.AuditEvent) (domain.AuditEvent, error) {
	recorded, err := repos.Audit().AppendAuditEvent(ctx, event)
	if err == nil && event.Action == domain.AuditActionUserUpdated {
		a.event = event
		if a.fail {
			return domain.AuditEvent{}, errors.New("audit failure after append")
		}
	}
	return recorded, err
}

func TestProfileAuditRollback(t *testing.T) {
	ctx := context.Background()
	audit := &profileAudit{}
	service, store, clock := newServiceWithConfig(t, func(cfg *authsvc.Config) { cfg.Audit = audit })
	owner, _ := setupOwner(t, service, clock)
	actor := app.AuthContext{User: owner.User}.Actor(domain.TransportWeb)
	head := func() string {
		t.Helper()
		h, err := store.Repositories().Audit().AuditHead(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return h.HeadHash
	}
	before := head()
	audit.fail = true
	zone := "America/New_York"
	patch := domain.PreferencePatch{TimeZone: &zone}
	result, err := service.UpdatePreferences(ctx, actor, patch)
	if authErrorCode(t, err) != app.AuthCodeInternal || result.UserID != "" || head() != before || audit.event.Action == "" {
		t.Fatalf("failed write leaked state: %v", err)
	}
	got, err := service.GetProfile(ctx, actor)
	if err != nil || !got.Preferences.TimeZone.IsAuto() {
		t.Fatalf("failed write persisted: %v", err)
	}
	audit.fail = false
	if _, err := service.UpdatePreferences(ctx, actor, patch); err != nil {
		t.Fatal(err)
	}
	detail := audit.event.Detail
	if head() == before || len(detail) != 4 || detail["timezone_present"] != true || detail["locale_present"] != false ||
		detail["time_format_present"] != false || detail["user_id"] != owner.User.ID {
		t.Fatal("unexpected preference audit")
	}
}
