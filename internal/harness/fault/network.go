package fault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Network is a fault-injecting HTTP reverse proxy placed between a client and a
// target service.
//
// A case points a client at the proxy instead of the service, then chooses how
// the next requests fail: refused connection, reset mid-response, an unreadable
// reply, an outage window or an added latency. The proxy always reaches the
// target unless a rule says otherwise, so it can also be used as a transparent
// recording proxy.
type Network struct {
	listener net.Listener
	server   *http.Server
	target   *url.URL

	mode     atomic.Value // modeState
	requests atomic.Int64
	failures atomic.Int64

	mu     sync.Mutex
	closed bool
	events []NetworkEvent
}

type modeKind string

const (
	modePassthrough modeKind = "passthrough"
	modeRefuse      modeKind = "refuse"
	modeReset       modeKind = "reset"
	modeGarbage     modeKind = "garbage"
	modeSlow        modeKind = "slow"
	modeStatus      modeKind = "status"
)

type modeState struct {
	kind modeKind
	// remaining bounds how many requests the mode applies to. Zero means the
	// mode applies until it is changed again.
	remaining int64
	delay     time.Duration
	status    int
}

// NetworkEvent records one decision the proxy made.
type NetworkEvent struct {
	At     time.Time
	Path   string
	Mode   string
	Status int
	Note   string
}

// NewNetwork starts a proxy to targetURL, which must be an absolute http URL.
func NewNetwork(targetURL string) (*Network, error) {
	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("fault: parse proxy target %q: %w", targetURL, err)
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, fmt.Errorf("fault: proxy target %q is not an http(s) URL", targetURL)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("fault: proxy listen: %w", err)
	}

	proxy := &Network{listener: listener, target: target}
	proxy.mode.Store(modeState{kind: modePassthrough})

	reverse := &httputil.ReverseProxy{
		Rewrite: func(req *httputil.ProxyRequest) {
			req.SetURL(target)
			req.SetXForwarded()
		},
		Transport: &http.Transport{
			// No keep-alive: a reset must reach the client, not be absorbed by a
			// pooled connection that another request can reuse.
			DisableKeepAlives: true,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: -1,
			}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			proxy.record(NetworkEvent{At: time.Now().UTC(), Path: r.URL.Path, Mode: "upstream-error", Note: err.Error()})
			w.WriteHeader(http.StatusBadGateway)
		},
	}

	proxy.server = &http.Server{
		Handler:           proxy.handle(reverse),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          nil,
	}

	go func() {
		if err := proxy.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			proxy.record(NetworkEvent{At: time.Now().UTC(), Mode: "serve-error", Note: err.Error()})
		}
	}()

	return proxy, nil
}

// URL reports the proxy base URL. Point a client here instead of the target.
func (n *Network) URL() string {
	return "http://" + n.listener.Addr().String()
}

// Requests reports how many requests the proxy handled.
func (n *Network) Requests() int64 {
	return n.requests.Load()
}

// Failures reports how many requests the proxy failed on purpose.
func (n *Network) Failures() int64 {
	return n.failures.Load()
}

// Events returns the recorded decisions.
func (n *Network) Events() []NetworkEvent {
	n.mu.Lock()
	defer n.mu.Unlock()

	return append([]NetworkEvent(nil), n.events...)
}

// RefuseNext makes the next n requests fail as if the service were unreachable.
func (n *Network) RefuseNext(count int) {
	n.setMode(modeState{kind: modeRefuse, remaining: int64(count)})
}

// ResetNext makes the next n requests receive a dropped connection.
func (n *Network) ResetNext(count int) {
	n.setMode(modeState{kind: modeReset, remaining: int64(count)})
}

// GarbageNext makes the next n requests receive a non-HTTP reply.
func (n *Network) GarbageNext(count int) {
	n.setMode(modeState{kind: modeGarbage, remaining: int64(count)})
}

// DelayNext adds latency to the next n requests.
func (n *Network) DelayNext(count int, delay time.Duration) {
	n.setMode(modeState{kind: modeSlow, remaining: int64(count), delay: delay})
}

// StatusNext answers the next n requests with a fixed status code, which models
// a service that is up but unhealthy.
func (n *Network) StatusNext(count, status int) {
	n.setMode(modeState{kind: modeStatus, remaining: int64(count), status: status})
}

// Heal restores the transparent pass-through behavior.
func (n *Network) Heal() {
	n.setMode(modeState{kind: modePassthrough})
}

// Close stops the proxy.
func (n *Network) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()

		return nil
	}
	n.closed = true
	n.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return n.server.Shutdown(ctx)
}

func (n *Network) setMode(state modeState) {
	n.mode.Store(state)
}

func (n *Network) record(event NetworkEvent) {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.events = append(n.events, event)
}

func (n *Network) handle(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n.requests.Add(1)
		state := n.mode.Load().(modeState)

		if state.remaining > 0 {
			// Consume one unit of the budget; the mode reverts to pass-through
			// when the budget is spent.
			next := state
			next.remaining--
			if next.remaining <= 0 {
				n.setMode(modeState{kind: modePassthrough})
			} else {
				n.setMode(next)
			}
		}

		switch state.kind {
		case modePassthrough:
			next.ServeHTTP(w, r)
		case modeRefuse:
			n.failures.Add(1)
			n.record(NetworkEvent{At: time.Now().UTC(), Path: r.URL.Path, Mode: "refuse", Status: http.StatusServiceUnavailable})
			w.Header().Set("Retry-After", "1")
			http.Error(w, "simulated network outage", http.StatusServiceUnavailable)
		case modeReset:
			n.failures.Add(1)
			n.record(NetworkEvent{At: time.Now().UTC(), Path: r.URL.Path, Mode: "reset"})
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				http.Error(w, "simulated reset", http.StatusBadGateway)

				return
			}
			// An abrupt close with no response is what a mid-flight failure
			// looks like to the caller.
			_ = conn.Close()
		case modeGarbage:
			n.failures.Add(1)
			n.record(NetworkEvent{At: time.Now().UTC(), Path: r.URL.Path, Mode: "garbage"})
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				http.Error(w, "simulated garbage", http.StatusBadGateway)

				return
			}
			// A status line that is not valid HTTP: a client cannot parse this
			// into a response, which is the difference between "the service
			// answered something odd" and "the transport is broken".
			_, _ = io.WriteString(buf, "NOT-HTTP 200 OK\r\nContent-Length: 5\r\n\r\n{}\n")
			_ = buf.Flush()
			_ = conn.Close()
		case modeSlow:
			n.record(NetworkEvent{At: time.Now().UTC(), Path: r.URL.Path, Mode: "slow", Note: state.delay.String()})
			time.Sleep(state.delay)
			next.ServeHTTP(w, r)
		case modeStatus:
			n.failures.Add(1)
			n.record(NetworkEvent{At: time.Now().UTC(), Path: r.URL.Path, Mode: "status", Status: state.status})
			http.Error(w, "simulated unhealthy service", state.status)
		default:
			next.ServeHTTP(w, r)
		}
	}
}

// IsConnectionError reports whether an error looks like a transport failure
// rather than an application-level rejection. Cases use it to assert that a
// transport failure was treated as retryable and not as a permanent answer.
func IsConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}

	// A reset or a garbage reply surfaces as a parse or unexpected-EOF error.
	text := strings.ToLower(err.Error())
	for _, marker := range []string{"connection reset", "unexpected eof", "malformed http", "server closed", "broken pipe"} {
		if strings.Contains(text, marker) {
			return true
		}
	}

	return false
}
