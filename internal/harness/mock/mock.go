// Package mock provides the disposable external services the integration
// harness talks to: an OIDC provider, Gotify and Healthchecks.io.
//
// The mocks are in-process HTTP servers on loopback ports. They exist so a
// required check never needs a real identity provider or a real notification
// service, and so a test can force exact responses such as "provider unreachable"
// or "token endpoint returns 500" without touching a third party.
//
// Every mock records the requests it served, which is how a case asserts
// delivery behavior such as "the notification was retried exactly twice".
package mock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/report"
)

// Server is a mock service listening on loopback.
type Server struct {
	name     string
	listener net.Listener
	server   *http.Server
	rep      *report.Recorder

	mu       sync.Mutex
	requests []Request
	closed   bool
}

// Request is one recorded request. The body is captured redacted, never raw.
type Request struct {
	Method    string
	Path      string
	Query     string
	Header    http.Header
	Body      string
	Status    int
	At        time.Time
	Remote    string
	UserAgent string
}

// Start binds the handler to an ephemeral loopback port and serves it.
func Start(name string, handler http.Handler, rep *report.Recorder) (*Server, error) {
	s, err := Listen(name, handler, rep)
	if err != nil {
		return nil, err
	}
	s.Serve()

	return s, nil
}

// Listen binds the handler to an ephemeral loopback port without serving it.
//
// Two-phase startup exists so a mock can resolve values that depend on its own
// address — an OIDC issuer is the base URL — before the first request can be
// handled. Serving before those values are set would be a data race on every
// request.
func Listen(name string, handler http.Handler, rep *report.Recorder) (*Server, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("mock %s: listen: %w", name, err)
	}

	s := &Server{name: name, listener: listener, rep: rep}
	s.server = &http.Server{
		Handler:           s.record(handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		ErrorLog:          nil,
	}

	return s, nil
}

// Serve starts accepting requests on the bound listener.
func (s *Server) Serve() {
	go func() {
		if err := s.server.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.rep.Log(s.name, "serve error: %v", err)
		}
	}()
	s.rep.Log(s.name, "listening on %s", s.URL())
}

// URL reports the base URL of the mock.
func (s *Server) URL() string {
	return "http://" + s.listener.Addr().String()
}

// Addr reports the host:port the mock listens on.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Name reports the mock's component name.
func (s *Server) Name() string {
	return s.name
}

// Requests returns a copy of the recorded requests.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Request(nil), s.requests...)
}

// RequestsTo counts the recorded requests whose path matches want.
func (s *Server) RequestsTo(want string) int {
	count := 0
	for _, req := range s.Requests() {
		if req.Path == want {
			count++
		}
	}

	return count
}

// Reset forgets every recorded request, so a case can assert on one phase.
func (s *Server) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.requests = nil
}

// Close stops the server.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()

		return nil
	}
	s.closed = true
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	s.rep.Log(s.name, "shutting down")
	if err := s.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("mock %s: shutdown: %w", s.name, err)
	}

	return nil
}

type recordingWriter struct {
	http.ResponseWriter
	status int
}

// WriteHeader records the first status the handler wrote.
func (w *recordingWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

// Write records an implicit 200 when the handler wrote a body without a status.
func (w *recordingWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}

	return w.ResponseWriter.Write(b)
}

func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 0)
		if r.Body != nil {
			body, _ = readLimited(r, 1<<16)
		}

		writer := &recordingWriter{ResponseWriter: w}
		next.ServeHTTP(writer, r)

		entry := Request{
			Method:    r.Method,
			Path:      r.URL.Path,
			Query:     r.URL.RawQuery,
			Header:    r.Header.Clone(),
			Body:      s.rep.Redactor().String(string(body)),
			Status:    writer.status,
			At:        time.Now().UTC(),
			Remote:    r.RemoteAddr,
			UserAgent: r.UserAgent(),
		}

		s.mu.Lock()
		s.requests = append(s.requests, entry)
		s.mu.Unlock()

		s.rep.Log(s.name, "%s %s -> %d", r.Method, r.URL.Path, writer.status)
	})
}
