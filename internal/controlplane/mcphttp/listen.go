package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// The `subscriptions/listen` response stream.
//
// The 2026-07-28 core turns a listen request into a Stream plan; this file owns the HTTP
// channel that carries it: SSE headers, the acknowledged notification, keep-alive comments,
// the bounded lease, the event filter, and the graceful close. It is the transport half of
// the protocol, not an event producer: the notification content (Tasks, MRTR, progress and
// resource change producers) belongs to #36 and plugs in through ListenSource.
//
// There is no protocol session here. The stream is identified by the JSON-RPC id of the
// listen request (`io.modelcontextprotocol/subscriptionId`), and a reconnect opens a new
// stream with a new request id. Nothing is replayed.

// ListenSource supplies server-to-client notifications for one subscription.
//
// Implementations must stop producing when ctx is cancelled and close the channel. A nil
// source is valid: the stream then carries the acknowledgement and keep-alives only.
type ListenSource interface {
	Subscribe(ctx context.Context, actor app.Actor, subscription ListenSubscription) (<-chan ListenEvent, error)
}

// ListenEvent is one notification a source asks the transport to deliver.
type ListenEvent struct {
	// Method is a JSON-RPC notification method, for example notifications/resources/updated.
	Method string
	// Params is the notification payload. The transport adds the subscription correlation key.
	Params map[string]any
}

// ListenSubscription is the accepted filter a source may produce for.
type ListenSubscription struct {
	// RequestID is the JSON-RPC id of the listen request.
	RequestID json.RawMessage
	// Filters is the acknowledged subset. A source must not produce outside it; the
	// transport re-checks every event before writing it.
	Filters mcp.NotificationFilter
	// RefreshActor re-resolves the stream principal from the current request credentials.
	// A source calls it before authorizing an event, so a permission reduction applies to
	// the next event rather than only to the next HTTP request. Nil keeps the opening actor.
	RefreshActor func(context.Context) (app.Actor, error)
}

// ListenConfig bounds the listen streams.
type ListenConfig struct {
	// KeepAlive is the interval between SSE keep-alive comments. Defaults to 30s.
	KeepAlive time.Duration
	// IdleTimeout ends a stream with no event or keep-alive. Defaults to 30m.
	IdleTimeout time.Duration
	// MaxLifetime ends a stream regardless of activity. Defaults to 1h.
	MaxLifetime time.Duration
	// MaxStreams bounds concurrent streams across the endpoint. Defaults to 128.
	MaxStreams int
	// MaxStreamsPerPrincipal bounds concurrent streams for one identity. Defaults to 8.
	MaxStreamsPerPrincipal int
	// Source produces notifications. Nil leaves the channel quiet.
	Source ListenSource
}

// withDefaults fills the documented bounds when a field is unset.
func (c ListenConfig) withDefaults() ListenConfig {
	if c.KeepAlive <= 0 {
		c.KeepAlive = 30 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 30 * time.Minute
	}
	if c.MaxLifetime <= 0 {
		c.MaxLifetime = time.Hour
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = 128
	}
	if c.MaxStreamsPerPrincipal <= 0 {
		c.MaxStreamsPerPrincipal = 8
	}
	return c
}

// AgentStatus reports whether an Agent identity is still active.
//
// It runs on each keep-alive, so revoking an Agent ends its listen streams at the next
// keep-alive rather than only on the next request. It never replaces per-request
// authentication; the stream was authenticated when it opened.
type AgentStatus func(ctx context.Context, agentID string) (bool, error)

// AgentRefresh re-reads an Agent's current grants and resource scopes.
//
// It is consulted on each keep-alive and before each task event so a narrowed grant applies
// without waiting for a new signed request. A revoked or disabled identity returns an error.
// When set, it takes precedence over AgentStatus.
type AgentRefresh func(ctx context.Context, agentID string) (app.Actor, error)

// serveListen writes one subscriptions/listen response stream.
func (h *Handler) serveListen(w http.ResponseWriter, r *http.Request, requestID string, actor app.Actor, stream *mcp.Stream) {
	if !h.acquireListen(actor) {
		h.writeProblem(w, r, requestID, rejection{
			status:            http.StatusTooManyRequests,
			code:              "lease_limit_exceeded",
			detail:            "the endpoint or this caller already has the maximum number of active subscription streams",
			recovery:          "retry_later",
			retryAfterSeconds: 30,
		})
		return
	}
	defer h.releaseListen(actor)

	flusher, ok := w.(http.Flusher)
	if !ok {
		h.writeProblem(w, r, requestID, rejection{
			status:   http.StatusInternalServerError,
			code:     codeInternalError,
			detail:   "this server cannot stream responses",
			recovery: "contact_owner",
		})
		return
	}

	// The HTTP server's WriteTimeout applies to the whole response. A listen stream is
	// deliberately long-lived, so clear the deadline for this response only. A transport
	// that does not support the controller keeps the server default and closes on it.
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Time{}); err != nil {
		h.cfg.Logger.Debug("mcp listen stream could not clear the write deadline", "request_id", requestID, "error", err)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	leaseID := uuid.NewString()
	h.cfg.Logger.Debug("mcp listen stream opened",
		"request_id", requestID, "lease_id", leaseID, "principal_kind", actor.Principal.Kind, "principal_id", actor.Principal.ID)
	defer func() {
		h.cfg.Logger.Debug("mcp listen stream closed", "request_id", requestID, "lease_id", leaseID)
	}()

	if !writeSSENotification(w, flusher, stream.Acknowledged) {
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	refreshActor := func(ctx context.Context) (app.Actor, error) {
		return h.revalidateListenActor(ctx, r, actor)
	}

	var events <-chan ListenEvent
	if h.cfg.Listen.Source != nil {
		source, err := h.cfg.Listen.Source.Subscribe(ctx, actor, ListenSubscription{
			RequestID:    stream.RequestID,
			Filters:      stream.Filters,
			RefreshActor: refreshActor,
		})
		if err != nil {
			h.cfg.Logger.Debug("mcp listen source failed", "request_id", requestID, "error", err)
			writeSSEClose(w, flusher, stream)
			return
		}
		events = source
	}

	keepAlive := time.NewTicker(h.cfg.Listen.KeepAlive)
	defer keepAlive.Stop()
	idle := time.NewTimer(h.cfg.Listen.IdleTimeout)
	defer idle.Stop()
	lifetime := time.NewTimer(h.cfg.Listen.MaxLifetime)
	defer lifetime.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-lifetime.C:
			writeSSEClose(w, flusher, stream)
			return
		case <-idle.C:
			writeSSEClose(w, flusher, stream)
			return
		case <-keepAlive.C:
			if _, err := refreshActor(ctx); err != nil {
				h.cfg.Logger.Debug("mcp listen stream revalidation failed", "request_id", requestID, "error", err)
				writeSSEClose(w, flusher, stream)
				return
			}
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
			resetTimer(idle, h.cfg.Listen.IdleTimeout)
		case event, open := <-events:
			if !open {
				writeSSEClose(w, flusher, stream)
				return
			}
			if !stream.Filters.EventAllowed(event.Method, event.Params) {
				continue
			}
			if !writeSSENotification(w, flusher, listenEventNotification(stream.RequestID, event)) {
				return
			}
			resetTimer(idle, h.cfg.Listen.IdleTimeout)
		}
	}
}

// revalidateListenActor proves the stream's principal is still allowed to hold it and
// returns the principal's current permissions.
//
// The stream was authenticated when it opened. Re-checking on every keep-alive and before
// every sourced event is what makes Agent revocation, session revocation and permission
// reduction take effect without waiting for a new request. The check never grants anything:
// it can only end the stream or replace the actor with a narrower current one.
func (h *Handler) revalidateListenActor(ctx context.Context, r *http.Request, actor app.Actor) (app.Actor, error) {
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		if h.cfg.AgentRefresh != nil {
			refreshed, err := h.cfg.AgentRefresh(ctx, actor.Principal.ID)
			if err != nil {
				return app.Actor{}, err
			}
			refreshed.Transport = domain.TransportMCP
			refreshed.RequestID = actor.RequestID
			return refreshed, nil
		}
		if h.cfg.AgentStatus == nil {
			return actor, nil
		}
		active, err := h.cfg.AgentStatus(ctx, actor.Principal.ID)
		if err != nil {
			return app.Actor{}, err
		}
		if !active {
			return app.Actor{}, errors.New("the Agent identity is no longer active")
		}
		return actor, nil
	}
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); authorization != "" {
		scheme, token, found := strings.Cut(authorization, " ")
		token = strings.TrimSpace(token)
		if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
			return app.Actor{}, errors.New("the Authorization header is not a Bearer credential")
		}
		if h.cfg.BearerAuth == nil {
			return app.Actor{}, errors.New("bearer credentials are not enabled on this endpoint")
		}
		refreshed, err := h.cfg.BearerAuth.AuthenticateBearer(ctx, token)
		if err != nil {
			return app.Actor{}, err
		}
		refreshed.Transport = domain.TransportMCP
		refreshed.RequestID = actor.RequestID
		return refreshed, nil
	}
	if h.cfg.Sessions == nil {
		return actor, nil
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return app.Actor{}, errors.New("the session cookie is no longer present")
	}
	actx, err := h.cfg.Sessions.Authenticate(ctx, cookie.Value, h.requestOrigin(r))
	if err != nil {
		return app.Actor{}, err
	}
	refreshed := actx.Actor(domain.TransportMCP)
	refreshed.RequestID = actor.RequestID
	return refreshed, nil
}

// acquireListen reserves one stream slot for the principal.
func (h *Handler) acquireListen(actor app.Actor) bool {
	h.listenMu.Lock()
	defer h.listenMu.Unlock()
	if h.listenActive >= h.cfg.Listen.MaxStreams {
		return false
	}
	if h.listenByPrincipal[actor.Principal.ID] >= h.cfg.Listen.MaxStreamsPerPrincipal {
		return false
	}
	h.listenActive++
	h.listenByPrincipal[actor.Principal.ID]++
	return true
}

// releaseListen returns one stream slot.
func (h *Handler) releaseListen(actor app.Actor) {
	h.listenMu.Lock()
	defer h.listenMu.Unlock()
	h.listenActive--
	remaining := h.listenByPrincipal[actor.Principal.ID] - 1
	if remaining <= 0 {
		delete(h.listenByPrincipal, actor.Principal.ID)
		return
	}
	h.listenByPrincipal[actor.Principal.ID] = remaining
}

// writeSSENotification writes one JSON-RPC message as an SSE data event.
func writeSSENotification(w http.ResponseWriter, flusher http.Flusher, notification mcp.Notification) bool {
	payload, err := json.Marshal(notification)
	if err != nil {
		return false
	}
	if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
		return false
	}
	flusher.Flush()
	return true
}

// writeSSEClose sends the graceful-close result for the listen request.
//
// The pinned schema defines the final result as the response to the original request, with
// the subscription id in `_meta`. A transport that just drops the connection is an abrupt
// disconnect; this is the explicit clean end.
func writeSSEClose(w http.ResponseWriter, flusher http.Flusher, stream *mcp.Stream) {
	final := map[string]any{
		"jsonrpc": "2.0",
		"id":      stream.RequestID,
		"result": map[string]any{
			"resultType": "complete",
			"_meta":      map[string]any{mcp.SubscriptionIDMetaKey: stream.RequestID},
		},
	}
	payload, err := json.Marshal(final)
	if err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
		return
	}
	flusher.Flush()
}

// listenEventNotification adds the subscription correlation key to one source event.
func listenEventNotification(requestID json.RawMessage, event ListenEvent) mcp.Notification {
	params := make(map[string]any, len(event.Params)+1)
	for name, value := range event.Params {
		params[name] = value
	}
	meta, _ := params["_meta"].(map[string]any)
	if meta == nil {
		meta = make(map[string]any, 1)
	}
	meta[mcp.SubscriptionIDMetaKey] = requestID
	params["_meta"] = meta
	return mcp.Notification{JSONRPC: "2.0", Method: event.Method, Params: params}
}

// resetTimer restarts a timer without leaking a pending fire.
func resetTimer(timer *time.Timer, duration time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(duration)
}
