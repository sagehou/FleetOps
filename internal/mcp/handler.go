package mcp

import "context"

// Handler dispatches one validated MCP request.
//
// The HTTP transport (#34) and the isolated 2025-11-25 compatibility adapter both depend on
// this interface instead of the concrete *Server. The seam keeps the stateless core free of
// net/http and of compatibility state, and lets a transport test substitute a handler without
// constructing the application services.
type Handler interface {
	// Handle validates and dispatches one request and returns the reply the transport must
	// write. It never writes HTTP itself.
	Handle(ctx context.Context, call Call) Reply
}

var _ Handler = (*Server)(nil)
