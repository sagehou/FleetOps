package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/mcp"
)

type listenBearer struct {
	inactive atomic.Bool
}

func (b *listenBearer) AuthenticateBearer(_ context.Context, token string) (app.Actor, error) {
	if token != "test-listen" || b.inactive.Load() {
		return app.Actor{}, errors.New("credential unavailable")
	}
	return agentActor(), nil
}

func credentialStreamHandler(t *testing.T, cfg Config) *Handler {
	t.Helper()
	cfg.Core = &stubCore{reply: &mcp.Reply{Status: http.StatusOK, Stream: testStreamPlan()}}
	handler, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestListenRefreshFailures(t *testing.T) {
	ctx := context.Background()
	request := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	expired := &stubSessions{err: errors.New("expired")}
	handler := credentialStreamHandler(t, Config{Sessions: expired})
	user := app.AuthContext{User: ownerUser()}.Actor(domain.TransportMCP)
	if _, err := handler.revalidateListenActor(ctx, request, user); err == nil {
		t.Fatal("expired browser session retained a subscription")
	}
	request.Header.Set("X-FleetOps-Agent-Id", "agent-1")
	for _, cfg := range []Config{
		{AgentAuth: &stubAgents{}},
		{
			AgentAuth: &stubAgents{},
			AgentRefresh: func(context.Context, string) (app.Actor, error) {
				return app.Actor{}, errors.New("unavailable")
			},
			AgentStatus: func(context.Context, string) (bool, error) { return true, nil },
		},
	} {
		handler := credentialStreamHandler(t, cfg)
		if _, err := handler.revalidateListenActor(ctx, request, agentActor()); err == nil {
			t.Fatal("signed stream remained active without a successful refresh")
		}
	}
}

func TestListenBearerRevalidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	initial := agentActor()
	initial.RequestID = "test-request"
	bearer := &stubBearer{token: "test-listen", actor: initial}
	handler := credentialStreamHandler(t, Config{
		BearerAuth: bearer,
		AgentRefresh: func(context.Context, string) (app.Actor, error) {
			return initial, nil
		},
	})
	request := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", nil)
	request.Header.Set("Authorization", "Bearer test-listen")
	bearer.actor.Scopes = nil
	got, err := handler.revalidateListenActor(ctx, request, initial)
	if err != nil || len(got.Scopes) != 0 || got.RequestID != initial.RequestID || got.Transport != domain.TransportMCP {
		t.Fatalf("credential refresh did not apply reduced scope: %v", err)
	}
	bearer.actor.Principal.ID = "other-agent"
	if _, err := handler.revalidateListenActor(ctx, request, initial); err == nil {
		t.Fatal("principal substitution accepted")
	}
	bearer.actor = initial
	bearer.actor.Principal.Kind = domain.PrincipalKindUser
	if _, err := handler.revalidateListenActor(ctx, request, initial); err == nil {
		t.Fatal("principal kind substitution accepted")
	}
	for _, reason := range []string{"revoked", "expired", "store unavailable"} {
		bearer.err = errors.New(reason)
		if _, err := handler.revalidateListenActor(ctx, request, initial); err == nil {
			t.Fatalf("accepted a failed credential check: %s", reason)
		}
	}

	// A signed refresh must not carry the previous bearer header: mixed credentials
	// are rejected rather than choosing a precedence.
	request.Header.Del("Authorization")
	request.Header.Set("X-FleetOps-Agent-Id", initial.Principal.ID)
	if _, err := handler.revalidateListenActor(ctx, request, initial); err != nil {
		t.Fatalf("failed signed Agent refresh: %v", err)
	}
}

func TestListenBearerClosure(t *testing.T) {
	for _, checkpoint := range []string{"keepalive", "event"} {
		t.Run(checkpoint, func(t *testing.T) {
			bearer := &listenBearer{}
			source := newTestListenSource()
			interval := time.Minute
			if checkpoint == "keepalive" {
				interval = 25 * time.Millisecond
			}
			listen := ListenConfig{
				Source: source, KeepAlive: interval, IdleTimeout: 2 * time.Minute, MaxLifetime: 3 * time.Minute,
			}
			handler := credentialStreamHandler(t, Config{
				Listen:     listen,
				BearerAuth: bearer,
				AgentRefresh: func(context.Context, string) (app.Actor, error) {
					return agentActor(), nil
				},
			})
			server := httptest.NewServer(handler)
			defer server.Close()
			headers := listenHeaders()
			headers["Authorization"] = "Bearer test-listen"
			stream := openListenSSE(t, server.Client(), server.URL+"/mcp", headers, false)
			defer stream.close()
			if ack := decodeNotification(t, stream.next(t, 3*time.Second)); ack.Method != mcp.NotificationSubscriptionsAcknowledged {
				t.Fatal("stream not acknowledged")
			}
			var subscription ListenSubscription
			select {
			case subscription = <-source.subscribed:
			case <-time.After(3 * time.Second):
				t.Fatal("source did not subscribe")
			}
			event := ListenEvent{Method: mcp.NotificationResourcesUpdated, Params: map[string]any{"uri": "fleetops://nodes"}}
			if checkpoint == "event" {
				source.events <- event
				if got := decodeNotification(t, stream.next(t, 3*time.Second)); got.Method != event.Method {
					t.Fatal("active credential did not receive its notification")
				}
			}

			bearer.inactive.Store(true)
			if checkpoint == "event" {
				if _, err := subscription.RefreshActor(context.Background()); err == nil {
					t.Fatal("source retained the revoked credential")
				}
				source.events <- event
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				frame := stream.next(t, time.Until(deadline))
				if frame.data == "" {
					continue
				}
				var final struct {
					Result map[string]any `json:"result"`
				}
				if err := json.Unmarshal([]byte(frame.data), &final); err != nil || final.Result == nil {
					t.Fatal("expected graceful closure without further notifications")
				}
				break
			}
			select {
			case <-source.released:
			case <-time.After(3 * time.Second):
				t.Fatal("revocation did not release the subscription")
			}
		})
	}
}
