package mcpexport

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Narrow read ports used by the export service.
//
// They exist so the service composes the repositories it needs without importing the whole
// persistence contract into every test and without a test having to implement dozens of unrelated
// methods. The production wiring passes the SQLite repositories, which satisfy these interfaces.

// TaskReader reads the evidence task one export covers.
type TaskReader interface {
	GetTask(ctx context.Context, id domain.TaskID) (domain.Task, error)
}

// LogReader reads one bounded, already-redacted log excerpt for a snapshot fragment.
type LogReader interface {
	Query(ctx context.Context, actor app.Actor, nodeID domain.NodeID, input app.LogQueryInput) (domain.LogResult, error)
}

// AuditReader reads the audit chain interval a snapshot recorded.
type AuditReader interface {
	GetAuditEvent(ctx context.Context, sequence int64) (domain.AuditEvent, error)
}

// AgentReader reads Agent identities for grant validation and scope narrowing.
type AgentReader interface {
	GetAgentIdentity(ctx context.Context, id domain.AgentIdentityID) (domain.AgentIdentity, error)
}

// UserReader reads the owning account of an Agent grant.
type UserReader interface {
	GetUser(ctx context.Context, id domain.UserID) (persistence.UserAccount, error)
}

// NodeReader reads one node so a group-scoped grant can be evaluated against the node's group.
type NodeReader interface {
	GetNode(ctx context.Context, id domain.NodeID) (domain.Node, error)
}

// AttachmentSource supplies the attachment bytes an adapter wants packaged with a snapshot.
//
// The MCP surface has no attachment-upload tool, so the production wiring may leave this nil.
// A deployment that has an evidence attachment store can supply it without changing the export
// rules: #47 re-validates, scans and redacts every attachment before packaging.
type AttachmentSource interface {
	Attachments(ctx context.Context, actor app.Actor, snapshot domain.EvidenceSnapshot) ([]app.EvidenceAttachmentInput, error)
}

// NodeGroupReader expands nested node groups for scope coverage.
type NodeGroupReader interface {
	ListDescendantGroupIDs(ctx context.Context, id domain.NodeGroupID) ([]domain.NodeGroupID, error)
}

// scopeCoverage answers "does this frozen grant cover that target" against current storage.
//
// Node groups can nest, and a node's group is a storage fact. Expanding the granted groups once
// per check keeps every caller on the same rule, including the download recheck after a scope
// narrowing.
type scopeCoverage struct {
	nodes  NodeReader
	groups NodeGroupReader
}

// scopesCover reports whether every target entry is inside the granted scope.
func (c scopeCoverage) scopesCover(ctx context.Context, granted, target []domain.ResourceScope) bool {
	expanded, unrestricted, ok := c.expand(ctx, granted)
	if !ok {
		return false
	}
	for _, entry := range target {
		if !c.entryCovered(ctx, expanded, unrestricted, entry) {
			return false
		}
	}
	return true
}

// expand resolves instance scope and every descendant of a granted node group.
func (c scopeCoverage) expand(ctx context.Context, granted []domain.ResourceScope) ([]domain.ResourceScope, bool, bool) {
	unrestricted := false
	expanded := make([]domain.ResourceScope, 0, len(granted))
	for _, entry := range granted {
		switch entry.Type {
		case contract.ScopeTypeInstance:
			unrestricted = true
		case contract.ScopeTypeNodeGroup:
			groups, err := c.groups.ListDescendantGroupIDs(ctx, entry.ID)
			if err != nil {
				return nil, false, false
			}
			if len(groups) == 0 {
				groups = []domain.NodeGroupID{entry.ID}
			}
			for _, group := range groups {
				expanded = append(expanded, domain.ResourceScope{
					Type: contract.ScopeTypeNodeGroup,
					ID:   group,
				})
			}
		default:
			expanded = append(expanded, entry)
		}
	}
	return expanded, unrestricted, true
}

// entryCovered reports whether one target entry is inside an expanded grant.
func (c scopeCoverage) entryCovered(ctx context.Context, granted []domain.ResourceScope,
	unrestricted bool, entry domain.ResourceScope) bool {
	if entry.Type == contract.ScopeTypeInstance {
		return unrestricted
	}
	if unrestricted {
		return true
	}
	switch entry.Type {
	case contract.ScopeTypeNode:
		node, err := c.nodes.GetNode(ctx, entry.ID)
		if err != nil {
			return false
		}
		return domain.ScopeCoversNode(granted, entry.ID, node.NodeGroupID)
	case contract.ScopeTypeNodeGroup:
		for _, candidate := range granted {
			if candidate.Type == contract.ScopeTypeNodeGroup && candidate.ID == entry.ID {
				return true
			}
		}
		return false
	case contract.ScopeTypeResource:
		for _, candidate := range granted {
			if candidate.Type == contract.ScopeTypeResource && candidate.ID == entry.ID {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// requireScopeEntries validates a request scope against the actor's own effective scope.
func (c scopeCoverage) requireScopeEntries(ctx context.Context, actorScopes []domain.ResourceScope,
	target []domain.ResourceScope) error {
	if len(target) == 0 {
		return app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the export scope is empty"))
	}
	if !c.scopesCover(ctx, actorScopes, target) {
		return app.NewExportFailure(app.ExportReasonScopeNotCovered,
			errors.New("the requested scope is not covered by the actor's effective scope"))
	}
	return nil
}

// scopesString renders a scope list for an audit detail without exposing free text.
func scopesString(scope []domain.ResourceScope) string {
	parts := make([]string, 0, len(scope))
	for _, entry := range scope {
		parts = append(parts, fmt.Sprintf("%s:%s", entry.Type, entry.ID))
	}
	return strings.Join(parts, ",")
}
