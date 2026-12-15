package mcp

import (
	"context"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Authorization ports for the read-only surface.
//
// Two layers answer authorization, and both run on every call because either alone is
// insufficient:
//
//  1. The application service reaches final decisions. Every node read goes through
//     app.NodeService, which takes an app.Actor and authorizes server-side against resource
//     scopes. That layer is owned by #3 and is not reimplemented here.
//  2. The Authorizer narrows visibility and pre-checks a call. It exists because tool and
//     resource *catalogues* are not application entities: nothing in internal/app lists
//     "which tools may this Agent see". #8 (authentication) and #31 (RBAC) will supply the
//     real implementation; #37 feeds it the Agent's effective permissions through the
//     bearer credential path.
//
// The direction of trust is one-way: this package may hide more than the application
// service allows, never less. A denial here is final; an allow here only means "continue to
// the service", which authorizes again. List filtering is visibility, never authorization.

// Action is one authorization decision this surface asks for.
//
// Actions are stable machine values, so a future RBAC policy can map them without parsing
// tool names, and audit detail can record what was asked rather than what was rendered.
type Action string

// The actions the read-only surface checks.
const (
	// ActionListNodes asks whether any node may be listed at all. It gates the
	// fleetops_list_nodes tool and the node collection resource.
	ActionListNodes Action = "nodes.list"
	// ActionReadNode asks whether one specific node may be read. It gates
	// fleetops_get_node_status, the per-node resources and the node entries a list returns.
	ActionReadNode Action = "nodes.read"
	// ActionReadNodeMetrics asks whether one node's metric history may be read. It is
	// separate from ActionReadNode because a role may see health without seeing telemetry.
	ActionReadNodeMetrics Action = "nodes.metrics.read"
	// ActionReadTask asks whether durable tasks may be read. It gates the Tasks extension
	// read path, the fallback task query tool and the task status subscription.
	ActionReadTask Action = "tasks.read"
	// ActionOperateTask asks whether a durable task may be cancelled. It is separate from
	// ActionReadTask because a role may observe work without being allowed to stop it.
	ActionOperateTask Action = "tasks.operate"
	// ActionListTasks asks whether the durable task collection may be paged. It is separate
	// from reading one task so a catalogue entry never implies a per-object grant.
	ActionListTasks Action = "tasks.list"
	// ActionReadPlan asks whether one Dry Run plan may be read. Plans include their impact
	// snapshot, so reading one is a fleet-wide observation rather than a task read.
	ActionReadPlan Action = "plans.read"
	// ActionListResources asks whether collected host resources may be read. The permission is
	// resources.read, not nodes.read: a role may see inventory without seeing telemetry.
	ActionListResources Action = "resources.list"
	// ActionListRelationships asks whether Resource Graph edges may be read. Both endpoints of
	// an edge must be in scope; the graph service enforces that again.
	ActionListRelationships Action = "graph.relationships.list"
	// ActionListPolicies asks whether collection policies may be paged.
	ActionListPolicies Action = "policies.list"
	// ActionReadPolicy asks whether one collection policy revision may be read.
	ActionReadPolicy Action = "policies.read"
	// ActionListDrifts asks whether configuration-drift records may be read. Drift payloads
	// are untrusted observations and never change authorization.
	ActionListDrifts Action = "drift.list"
	// ActionQueryLogs asks whether one bounded log excerpt may be read. The action carries a
	// node target, so a caller cannot use a broad grant to enumerate another node's logs.
	ActionQueryLogs Action = "logs.query"
	// ActionPlanOperation asks whether the caller may create a controlled-operation Dry Run
	// plan. It maps to plans.create; it never implies approval authority.
	ActionPlanOperation Action = "operations.plan"
	// ActionRestartService and ActionRestartContainer are the convenience plan tools. They are
	// separate actions so a catalogue grant can hide one tool without hiding the generic plan
	// tool, while all three still require plans.create.
	ActionRestartService   Action = "operations.restart_service"
	ActionRestartContainer Action = "operations.restart_container"
	// ActionExecuteOperation asks whether the caller may bind an already approved operation
	// plan to its single execution task. It maps to tasks.operate and is rechecked per node.
	ActionExecuteOperation Action = "operations.execute"
	// ActionListSkills asks whether the installed Skill catalogue may be read.
	ActionListSkills Action = "skills.list"
	// ActionInvokeSkill asks whether one Skill may be rendered for the caller.
	ActionInvokeSkill Action = "skills.invoke"

	// MCP evidence-export actions (Issue #48). They all require evidence.export; the service
	// re-checks the active preauthorization, the frozen scope and the category whitelist on every
	// call, so this catalogue decision is visibility rather than authorization.
	//
	// Preauthorization management is additionally Owner/Admin-only and is enforced in the
	// application service, not by hiding the tool.
	ActionCreateExportPreauthorization Action = "evidence.export_preauthorization.create"
	ActionListExportPreauthorizations  Action = "evidence.export_preauthorization.list"
	ActionRevokeExportPreauthorization Action = "evidence.export_preauthorization.revoke"
	ActionStartEvidenceExport          Action = "evidence.export.start"
	ActionReadEvidenceExport           Action = "evidence.export.read"
	ActionCancelEvidenceExport         Action = "evidence.export.cancel"
	ActionDownloadEvidenceExport       Action = "evidence.export.download"
)

// Target identifies what a decision is about.
//
// Exactly the identifiers relevant to the action are set; an unset field means "not scoped
// to that object", which is how an instance-wide question is expressed.
type Target struct {
	NodeID      *domain.NodeID
	NodeGroupID *domain.NodeGroupID
	ResourceID  *domain.ResourceID
	TaskID      *domain.TaskID
	Action      Action
}

// Decision is the outcome of one authorization check.
//
// Reason is a stable code (for example `scope_not_granted`) and never a localized sentence:
// it goes into audit detail and, at most, into a client's error table.
type Decision struct {
	Allowed bool
	Reason  string
}

// deny is the decision for a refused action.
func deny(reason string) Decision { return Decision{Allowed: false, Reason: reason} }

// Authorizer decides whether the caller may see or invoke one capability.
//
// Implementations must be safe for concurrent use and must decide from the actor's current
// grants on every call: a cached decision would keep a revoked permission alive, which
// security invariant 8 forbids.
type Authorizer interface {
	// Authorize decides one action on one target for the authenticated actor.
	//
	// An error means the decision could not be made, which the server treats as a denial
	// (fail closed) and reports as an internal failure rather than an empty result.
	Authorize(ctx context.Context, actor app.Actor, target Target) (Decision, error)
}

// DenyAll is the fail-closed Authorizer used until a real policy decision point exists.
//
// It exists so wiring a server without authorization is a deliberate act with an obviously
// safe consequence: every tool and resource disappears from the catalogue and every call is
// refused. A server that silently defaulted to "allow" would expose the whole fleet the
// first time an integration forgot one argument.
type DenyAll struct{}

// Authorize implements Authorizer.
func (DenyAll) Authorize(context.Context, app.Actor, Target) (Decision, error) {
	return deny("authorizer_deny_all"), nil
}

// RateClass separates read and write quotas. Observation, prompt, completion and resource
// methods spend read quota; the cooperative task cancellation methods spend write quota, so a
// write cannot silently consume the read budget.
type RateClass string

// Declared rate classes.
const (
	RateClassRead  RateClass = "read"
	RateClassWrite RateClass = "write"
)

// LimitDecision is one rate-limit verdict.
type LimitDecision struct {
	Allowed bool
	// RetryAfterSeconds is reported in the Problem document and, by the transport, in the
	// Retry-After header.
	RetryAfterSeconds int
}

// RateLimiter enforces global and per-Agent quotas.
//
// #37 owns the policy: limits, burst sizes, read/write separation, Retry-After values and
// the Owner/Admin exemption. The production binary installs its bounded limiter; this port
// keeps the call path independent of the policy implementation.
type RateLimiter interface {
	// Allow spends one request of the given class for this actor.
	Allow(ctx context.Context, actor app.Actor, class RateClass) (LimitDecision, error)
}

// Unlimited is the placeholder limiter.
//
// It deliberately allows everything instead of guessing thresholds: inventing a limit that
// the owner never approved would either throttle legitimate automation or imply protection
// the deployment does not have. docs/MCP-READONLY.md records this as an open integration
// point owned by #37.
type Unlimited struct{}

// Allow implements RateLimiter.
func (Unlimited) Allow(context.Context, app.Actor, RateClass) (LimitDecision, error) {
	return LimitDecision{Allowed: true}, nil
}
