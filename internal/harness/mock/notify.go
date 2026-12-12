package mock

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/report"
)

// Gotify is a mock Gotify push-notification server.
//
// Issue #15 owns the notification pipeline. The mock exposes the message API so
// cases can assert durable delivery behavior: a notification that cannot be
// delivered is retried a bounded number of times, duplicates carry a stable
// identity, and a failing endpoint never loses the underlying event.
type Gotify struct {
	Server *Server

	mu       sync.Mutex
	messages []GotifyMessage
	failures int
	failNext int
	token    string
}

// GotifyMessage is one accepted push message.
type GotifyMessage struct {
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Priority  int       `json:"priority"`
	ID        int       `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	// Duplicate counts how many times the same identity was delivered.
	Duplicate bool `json:"duplicate"`
}

// GotifyOptions configures the mock.
type GotifyOptions struct {
	// AppToken is the token the mock accepts. Defaults to a random value the
	// harness registers with its redactor.
	AppToken string
}

// StartGotify starts a mock Gotify server.
func StartGotify(opts GotifyOptions, rep *report.Recorder) (*Gotify, error) {
	token := opts.AppToken
	if token == "" {
		token = "gotify-app-" + randomToken(18)
	}

	gotify := &Gotify{token: token}
	server, err := Start("mock-gotify", gotify.routes(), rep)
	if err != nil {
		return nil, err
	}
	gotify.Server = server

	return gotify, nil
}

// URL reports the base URL.
func (g *Gotify) URL() string {
	return g.Server.URL()
}

// Token reports the app token the mock accepts. The harness registers it with
// the redactor so a leaked log line cannot publish a usable credential.
func (g *Gotify) Token() string {
	return g.token
}

// Close stops the mock.
func (g *Gotify) Close() error {
	return g.Server.Close()
}

// Messages returns accepted messages in delivery order.
func (g *Gotify) Messages() []GotifyMessage {
	g.mu.Lock()
	defer g.mu.Unlock()

	return append([]GotifyMessage(nil), g.messages...)
}

// FailNext makes the next n deliveries answer 500.
func (g *Gotify) FailNext(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.failNext = n
}

// Failures reports how many deliveries were refused.
func (g *Gotify) Failures() int {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.failures
}

// Reset clears the recorded messages and the failure counter.
func (g *Gotify) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.messages = nil
	g.failures = 0
	g.failNext = 0
}

func (g *Gotify) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /message", g.pushMessage)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	return mux
}

func (g *Gotify) pushMessage(w http.ResponseWriter, r *http.Request) {
	if !g.authorized(r) {
		// A wrong token is an authorization failure, not a transient outage, so
		// it is answered without consuming a retry budget.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "errorCode": "unauthorized", "errorDescription": "bad app token"})

		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unparsable body"})

		return
	}

	var raw struct {
		Title    string `json:"title"`
		Message  string `json:"message"`
		Priority int    `json:"priority"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body is not JSON"})

		return
	}

	g.mu.Lock()
	if g.failNext > 0 {
		g.failNext--
		g.failures++
		g.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "simulated outage"})

		return
	}

	// The harness uses the title and message as the delivery identity, because
	// that is what a deduplicating notifier can compare without trusting a
	// client-supplied key.
	for _, existing := range g.messages {
		if existing.Title == raw.Title && existing.Message == raw.Message {
			g.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]string{"error": "duplicate message suppressed"})

			return
		}
	}

	message := GotifyMessage{
		Title:     raw.Title,
		Message:   raw.Message,
		Priority:  raw.Priority,
		ID:        len(g.messages) + 1,
		CreatedAt: time.Now().UTC(),
	}
	g.messages = append(g.messages, message)
	g.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"id": message.ID})
}

func (g *Gotify) authorized(r *http.Request) bool {
	// The documented Gotify header is X-Gotify-Key. Accepting it here keeps the mock
	// faithful to the adapter Issue #15 implements, and accepting Authorization/query
	// as well lets a case exercise either convention without the mock deciding for it.
	if token := strings.TrimSpace(r.Header.Get("X-Gotify-Key")); token != "" {
		return token == g.token
	}
	token := bearerToken(r)
	if token != "" {
		return token == g.token
	}

	// Gotify also accepts the token as a query parameter; the mock accepts both
	// so #15 can choose either without the mock deciding for it.
	return r.URL.Query().Get("token") == g.token
}

// Healthchecks is a mock Healthchecks.io ping endpoint.
//
// Issue #27 owns the Healthchecks integration. The mock accepts success,
// failure and start pings and records them, so cases can assert that a
// scheduled check reports failure when the work failed and never reports
// success optimistically.
type Healthchecks struct {
	Server *Server

	mu     sync.Mutex
	pings  []Ping
	failOn int
}

// Ping is one recorded check-in.
type Ping struct {
	Check     string
	Kind      string
	Body      string
	At        time.Time
	Query     string
	UserAgent string
}

// StartHealthchecks starts a mock Healthchecks server.
func StartHealthchecks(rep *report.Recorder) (*Healthchecks, error) {
	healthchecks := &Healthchecks{}
	server, err := Start("mock-healthchecks", healthchecks.routes(), rep)
	if err != nil {
		return nil, err
	}
	healthchecks.Server = server

	return healthchecks, nil
}

// URL reports the base URL.
func (h *Healthchecks) URL() string {
	return h.Server.URL()
}

// Close stops the mock.
func (h *Healthchecks) Close() error {
	return h.Server.Close()
}

// FailPings makes the next n pings answer 503.
func (h *Healthchecks) FailPings(n int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.failOn = n
}

// Pings returns the recorded check-ins.
func (h *Healthchecks) Pings() []Ping {
	h.mu.Lock()
	defer h.mu.Unlock()

	return append([]Ping(nil), h.pings...)
}

// PingsFor counts recorded check-ins for one check id.
func (h *Healthchecks) PingsFor(check string) int {
	count := 0
	for _, ping := range h.Pings() {
		if ping.Check == check {
			count++
		}
	}

	return count
}

// Reset clears the recorded pings.
func (h *Healthchecks) Reset() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.pings = nil
	h.failOn = 0
}

func (h *Healthchecks) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ping/{check}", h.ping)
	mux.HandleFunc("GET /ping/{check}", h.ping)
	// Healthchecks exposes variants under a suffix such as /ping/<id>/fail.
	mux.HandleFunc("POST /ping/{check}/{kind}", h.ping)
	mux.HandleFunc("GET /ping/{check}/{kind}", h.ping)

	return mux
}

func (h *Healthchecks) ping(w http.ResponseWriter, r *http.Request) {
	check := r.PathValue("check")
	kind := r.PathValue("kind")
	if kind == "" {
		kind = "success"
	}

	switch kind {
	case "success", "fail", "start", "log":
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown ping kind"})

		return
	}

	body := make([]byte, 0)
	if r.Body != nil {
		data, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unreadable body"})

			return
		}
		body = data
	}

	h.mu.Lock()
	if h.failOn > 0 {
		h.failOn--
		h.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "simulated outage"})

		return
	}

	h.pings = append(h.pings, Ping{
		Check:     check,
		Kind:      kind,
		Body:      h.Server.rep.Redactor().String(string(body)),
		At:        time.Now().UTC(),
		Query:     r.URL.RawQuery,
		UserAgent: r.UserAgent(),
	})
	h.mu.Unlock()

	// Healthchecks answers with a short plain-text confirmation.
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "OK "+strconv.Itoa(len(check))+"\n")
}

// PingURL builds the check-in URL for a check id.
func (h *Healthchecks) PingURL(check string) string {
	return strings.TrimSuffix(h.URL(), "/") + "/ping/" + check
}
