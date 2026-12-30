package authsvc

import (
	"context"
	"errors"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

var _ app.ProfileService = (*Service)(nil)

func profileDenied() error {
	return app.NewAuthError(app.AuthCodePermissionDenied, "profile access denied")
}

// Record refusals after the read transaction or failed write has released its connection.
func (s *Service) profileError(ctx context.Context, actor app.Actor, err error) error {
	mapped := mapStoreError(err)
	authErr, ok := app.AsAuthError(mapped)
	if !ok || authErr.Code != app.AuthCodePermissionDenied {
		return mapped
	}
	// An incomplete principal cannot be attributed to a valid audit actor.
	if _, err := domain.NewPrincipal(actor.Principal.Kind, actor.Principal.ID); err != nil {
		return mapped
	}
	if actor.Principal.Kind == domain.PrincipalKindAgent && (actor.OwningUserID == nil || *actor.OwningUserID == "") {
		return mapped
	}
	actor.Principal.DisplayName = ""
	if auditErr := s.RecordDenial(ctx, actor, nil, "profile_access_denied"); auditErr != nil {
		return auditErr
	}
	return mapped
}

func (s *Service) profileCaller(ctx context.Context, repos persistence.Repositories, actor app.Actor) (domain.User, error) {
	if actor.Principal.Kind != domain.PrincipalKindUser || actor.Principal.ID == "" {
		return domain.User{}, profileDenied()
	}
	user, err := s.loadUser(ctx, repos, actor.Principal.ID)
	if errors.Is(err, persistence.ErrNotFound) || (err == nil && user.Status != domain.UserStatusActive) {
		return domain.User{}, profileDenied()
	}
	return user, err
}

func profileOf(user domain.User, preferences domain.ProfilePreferences) domain.Profile {
	roles := append([]string{string(user.Role)}, user.CustomRoles...)
	return domain.Profile{
		UserID: user.ID, Username: user.Username, DisplayName: user.DisplayName, Email: user.Email,
		Roles: roles, Preferences: preferences, MFAEnrolled: user.MFAEnrolled,
		CreatedAt: user.CreatedAt, UpdatedAt: user.UpdatedAt, LastLoginAt: user.LastLoginAt,
	}
}

// GetProfile returns the active caller's account and rendering preferences.
func (s *Service) GetProfile(ctx context.Context, actor app.Actor) (domain.Profile, error) {
	return s.GetProfileFor(ctx, actor, actor.Principal.ID)
}

func profileAdmin(actor app.Actor) bool {
	return (actor.Role == domain.RoleOwner || actor.Role == domain.RoleAdmin) && actor.Can(domain.PermissionUsersRead)
}

// GetProfileFor intersects the request grants with the current administrator grants.
func (s *Service) GetProfileFor(ctx context.Context, actor app.Actor, userID domain.UserID) (domain.Profile, error) {
	var profile domain.Profile
	err := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		user, err := s.profileCaller(ctx, repos, actor)
		if err != nil {
			return err
		}
		if userID != user.ID {
			current := app.AuthContext{User: user}
			if userID == "" || !profileAdmin(actor) || !profileAdmin(current.Actor(actor.Transport)) {
				return profileDenied()
			}
			scopes, err := resolveEffectiveScopes(ctx, repos, user.Scopes)
			if err != nil {
				return err
			}
			target, err := s.loadUser(ctx, repos, userID)
			if errors.Is(err, persistence.ErrNotFound) {
				return profileDenied()
			}
			if err != nil {
				return err
			}
			for _, grants := range [][]domain.ResourceScope{actor.Scopes, scopes} {
				covered, err := scopeCoversTarget(ctx, repos, grants, target.Scopes)
				if err != nil {
					return err
				}
				if !covered {
					return profileDenied()
				}
			}
			user = target
		}
		preferences, err := repos.Profiles().GetPreferences(ctx, user.ID)
		if err != nil {
			return err
		}
		profile = profileOf(user, preferences)
		return nil
	})
	if err != nil {
		return domain.Profile{}, s.profileError(ctx, actor, err)
	}
	return profile, nil
}

func unsupportedPreference(field string) error {
	err := fieldError(field, errors.New("unsupported profile preference"))
	err.InvalidParamCode = "unsupported_value"
	return err
}

func validatePreferences(patch domain.PreferencePatch) error {
	if value := patch.Locale; value != nil {
		if _, err := domain.NewLocalePreference(*value, nil); err != nil || len(*value) > 35 || strings.TrimSpace(*value) != *value {
			return unsupportedPreference("preferred_locale")
		}
	}
	// Go accepts "Local" as the server zone. It is not a portable device preference.
	if value := patch.TimeZone; value != nil {
		if _, err := domain.NewTimeZonePreference(*value); err != nil || len(*value) > 64 || strings.TrimSpace(*value) != *value || *value == "Local" {
			return unsupportedPreference("timezone")
		}
	}
	if value := patch.TimeFormat; value != nil {
		switch *value {
		case domain.TimeFormatAuto, domain.TimeFormat12, domain.TimeFormat24:
		default:
			return unsupportedPreference("time_format")
		}
	}
	return nil
}

// UpdatePreferences commits the caller's partial update and its audit event together.
func (s *Service) UpdatePreferences(ctx context.Context, actor app.Actor, patch domain.PreferencePatch) (domain.Profile, error) {
	var profile domain.Profile
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		user, err := s.profileCaller(ctx, repos, actor)
		if err != nil {
			return err
		}
		if err := validatePreferences(patch); err != nil {
			return err
		}
		preferences, err := repos.Profiles().UpdatePreferences(ctx, user.ID, patch, s.now())
		if errors.Is(err, persistence.ErrInvalidRecord) && patch.TimeZone != nil {
			return unsupportedPreference("timezone")
		}
		if err != nil {
			return err
		}
		profile = profileOf(user, preferences)
		transport := actor.Transport
		if transport == "" {
			transport = domain.TransportREST
		}
		return s.appendAudit(ctx, repos, &app.AuthContext{User: user}, domain.AuditActionUserUpdated,
			domain.AuditOutcomeSuccess, transport, "", "", map[string]any{
				"user_id": user.ID, "locale_present": patch.Locale != nil,
				"timezone_present": patch.TimeZone != nil, "time_format_present": patch.TimeFormat != nil,
			})
	})
	if err != nil {
		return domain.Profile{}, s.profileError(ctx, actor, err)
	}
	return profile, nil
}

// ResolveLocale applies saved preferences before accepted tags and the catalog fallback.
func (s *Service) ResolveLocale(ctx context.Context, actor app.Actor) (string, error) {
	profile, err := s.GetProfile(ctx, actor)
	if err != nil {
		return "", err
	}
	return profile.Preferences.Locale.Resolve(actor.AcceptedLocales, nil), nil
}
