package httpapi

import (
	"errors"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/policy"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// serviceError maps a feature-service sentinel onto the stable API problem code.
//
// The application services own the decision; the adapter owns only the protocol mapping.
// An unrecognized error stays an internal error, so a new failure mode can never be
// reported as a client mistake by accident.
func serviceError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, agents.ErrInvalidToken),
		errors.Is(err, agents.ErrForbidden),
		errors.Is(err, telemetry.ErrForbidden),
		errors.Is(err, policy.ErrForbidden):
		return app.NewAuthError(app.AuthCodePermissionDenied, err.Error())
	case errors.Is(err, telemetry.ErrInvalidReport), errors.Is(err, policy.ErrInvalidPolicy):
		authErr := app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
		var validationErr *telemetry.ValidationError
		if errors.As(err, &validationErr) {
			authErr.Field = validationErr.Field
			authErr.InvalidParamCode = validationErr.Code
		}
		return authErr
	case errors.Is(err, agents.ErrNotFound), errors.Is(err, policy.ErrNotFound), errors.Is(err, policy.ErrNoPolicy):
		return app.NewAuthError(app.AuthCodeNotFound, err.Error())
	case errors.Is(err, agents.ErrConflict), errors.Is(err, policy.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, err.Error())
	case errors.Is(err, agents.ErrIdempotencyConflict), errors.Is(err, policy.ErrIdempotencyConflict):
		return app.NewAuthError(app.AuthCodeIdempotencyConflict, err.Error())
	case errors.Is(err, agents.ErrInvalid):
		return app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the database is busy; retry the request after the writer releases the lock")
	default:
		return err
	}
}
