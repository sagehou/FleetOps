// Package grantwrite shares validation and replay rules for administrator grant changes.
package grantwrite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Request binds a manager and target to one revision and canonical change.
type Request struct {
	persistence.IdempotencyRecord
	Expected int64
	Scopes   []domain.ResourceScope
}

// New prepares a canonical request without storing the raw idempotency key.
func New(user domain.UserID, endpoint, keyValue string, expected int64, perms []domain.Permission, targets []domain.ResourceScope) (Request, error) {
	// Keep nil distinct from [] and sort copies, leaving caller memory intact.
	permissions := slices.Clone(perms)
	slices.Sort(permissions)
	scopes := slices.Clone(targets)
	slices.SortFunc(scopes, func(a, b domain.ResourceScope) int {
		if a.Type != b.Type {
			return strings.Compare(string(a.Type), string(b.Type))
		}
		return strings.Compare(a.ID, b.ID)
	})
	raw, err := json.Marshal(struct {
		Version     int64
		Permissions []domain.Permission
		Scopes      []domain.ResourceScope
	}{expected, permissions, scopes})
	if err != nil {
		return Request{}, err
	}
	key := sha256.Sum256([]byte(keyValue))
	body := sha256.Sum256(raw)
	return Request{
		IdempotencyRecord: persistence.IdempotencyRecord{
			UserID: user, Endpoint: endpoint, StatusCode: 200,
			KeyHash: hex.EncodeToString(key[:]), BodyHash: hex.EncodeToString(body[:]),
		},
		Expected: expected,
		Scopes:   scopes,
	}, nil
}

// Lookup runs after authorization and before mutation under the same writer.
// A durable replay takes precedence over a now-stale expected revision.
func (r *Request) Lookup(ctx context.Context, repos persistence.Repositories, version int64) (string, error) {
	saved, err := repos.Auth().GetIdempotency(ctx, r.UserID, r.Endpoint, r.KeyHash)
	if errors.Is(err, persistence.ErrNotFound) {
		if version != r.Expected {
			return "", app.NewAuthError(app.AuthCodeConflict, "the grant revision changed")
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if saved.BodyHash != r.BodyHash {
		return "", app.NewAuthError(app.AuthCodeIdempotencyConflict, "the grant key was used with different content")
	}
	if saved.Response == "" {
		return "", persistence.ErrCorrupt
	}
	return saved.Response, nil
}

// ValidateTargets checks existence even for an instance-wide administrator.
// Call only after checking the caller's scope to avoid exposing hidden IDs.
func ValidateTargets(ctx context.Context, repos persistence.Repositories, scopes []domain.ResourceScope) error {
	for _, scope := range scopes {
		var err error
		switch scope.Type {
		case contract.ScopeTypeInstance:
			continue
		case contract.ScopeTypeNode:
			var node domain.Node
			node, err = repos.Nodes().GetNode(ctx, scope.ID)
			if err == nil && node.Status() == contract.NodeStatusRetired {
				return validationError("scopes", "inactive target")
			}
		case contract.ScopeTypeNodeGroup:
			var group domain.NodeGroup
			group, err = repos.NodeGroups().GetNodeGroup(ctx, scope.ID)
			if err == nil && group.Status() == contract.NodeGroupStatusArchived {
				return validationError("scopes", "inactive target")
			}
		case contract.ScopeTypeResource:
			_, err = repos.Telemetry().GetResource(ctx, scope.ID)
		default:
			return validationError("scopes", "unknown scope type")
		}
		if errors.Is(err, persistence.ErrNotFound) {
			return validationError("scopes", "unknown target")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ValidateKey enforces the common Idempotency-Key contract.
func ValidateKey(key string) error {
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

// ValidateScopes rejects duplicate or malformed scopes without silently
// narrowing a mixed batch.
func ValidateScopes(scopes []domain.ResourceScope) error {
	if len(scopes) > 64 {
		return validationError("scopes", "at most 64 scopes may be assigned")
	}
	seen := make(map[domain.ResourceScope]bool, len(scopes))
	for _, scope := range scopes {
		if seen[scope] {
			return validationError("scopes", "duplicate scope")
		}
		seen[scope] = true
		if _, scopeErr := domain.NewResourceScope(scope.Type, scope.ID); scopeErr != nil {
			return validationError("scopes", scopeErr.Error())
		}
	}
	return nil
}

type changeKey struct{}

// WithChangeID links grant and task audit entries in a single transaction.
func WithChangeID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, changeKey{}, id)
}

// ChangeID returns the server-generated reference, never the client's key.
func ChangeID(ctx context.Context) string {
	id, _ := ctx.Value(changeKey{}).(string)
	return id
}
