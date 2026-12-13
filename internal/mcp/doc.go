// Package mcp implements the FleetOps MCP surface for protocol revision 2026-07-28.
//
// The observation tools and resources are read-only by construction. The Tasks extension and
// the fallback task tools control durable work through app.TaskService; they never execute a
// plan, approve anything or write storage directly.
//
// Boundaries this package keeps, and why:
//
//   - No transport. Issue #34 owns the stateless Streamable HTTP adapter and the isolated
//     2025-11-25 compatibility shim; both call Server.Handle with the request metadata they
//     received. There is no net/http import, no SSE writer, no protocol session and no
//     Mcp-Session-Id in this package, and boundary_test.go fails if one appears.
//   - No business rules. Every tool and resource calls an application service
//     (internal/app) with the authenticated app.Actor, so REST, CLI and MCP share one
//     authorization, filtering, task and audit path.
//   - No authentication. The transport resolves the credential and hands over an
//     app.Actor; #8 and #37 own credential storage, opaque tokens and rate limits. This
//     package never parses a token, a password or an OIDC assertion.
//   - Authorization narrows, it never grants. Authorizer filters what is visible and
//     re-checks every call and read, while the application service authorizes again. A
//     denial here is final; an allow here is never sufficient on its own. List filtering is
//     visibility, not authorization.
//
// Vocabulary — protocol revisions, request rejection codes and error codes — comes from
// internal/domain/contract, generated from api/openapi/components/mcp.yaml and
// api/openapi/components/common.yaml. This package declares no competing enum.
//
// The surface, tool list and the integration points left for later Issues are described in
// docs/MCP-READONLY.md; the Tasks extension, MRTR and task subscriptions are described in
// docs/MCP-TASKS.md.
package mcp
