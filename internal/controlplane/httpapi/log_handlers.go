package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// WebSocket frame type values. They are the wire values of the LogStreamFrame schema.
const (
	logFrameLine      = "line"
	logFrameKeepAlive = "keepalive"
	logFrameEnd       = "end"
	logFrameError     = "error"
)

// logStreamKeepAlive is shorter than the Agent's chunk lease renewal, so a quiet stream is
// visible to the browser without producing data.
const logStreamKeepAlive = 15 * time.Second

// handleQueryLogs returns one bounded, redacted excerpt.
func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.LogQueryRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if request.Follow != nil && *request.Follow {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed,
			"follow is only accepted by the stream endpoint"))
		return
	}
	input, err := logQueryInput(request)
	if err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.cfg.Logs.Query(r.Context(), actx.Actor(domain.TransportREST),
		domain.NodeID(r.PathValue("nodeId")), input)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiLogQueryResult(result))
}

// handleStreamLogs upgrades the request to a WebSocket and relays the bounded stream.
func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if !isWebSocketUpgrade(r) {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the stream endpoint requires a WebSocket upgrade"))
		return
	}
	if err := s.checkWebSocketOrigin(r); err != nil {
		problem(w, r, err)
		return
	}
	input, err := logQueryInputFromQuery(r)
	if err != nil {
		problem(w, r, err)
		return
	}
	handle, err := s.cfg.Logs.Stream(r.Context(), actx.Actor(domain.TransportWeb),
		domain.NodeID(r.PathValue("nodeId")), input)
	if err != nil {
		problem(w, r, err)
		return
	}
	defer handle.Close()

	conn, err := upgradeWebSocket(w, r)
	if err != nil {
		// The service already leased a request; Close above releases it. A failed upgrade is
		// a client/protocol error, not an authorization denial.
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the WebSocket upgrade could not be completed"))
		return
	}
	disconnected := conn.ReadLoop()
	defer conn.Close()

	if !writeLogFrame(conn, generated.LogStreamFrame{Type: logFrameKeepAlive}) {
		return
	}

	keepAlive := time.NewTicker(logStreamKeepAlive)
	defer keepAlive.Stop()
	lifetime := time.NewTimer(domain.MaxLogStreamDuration)
	defer lifetime.Stop()

	for {
		select {
		case <-disconnected:
			return
		case <-lifetime.C:
			handle.Close()
			_ = writeLogFrame(conn, generated.LogStreamFrame{Type: logFrameEnd, Reason: pointer("timeout")})
			return
		case <-keepAlive.C:
			if !writeLogFrame(conn, generated.LogStreamFrame{Type: logFrameKeepAlive}) {
				return
			}
		case line, open := <-handle.Lines():
			if !open {
				reason := handle.Reason()
				if reason != "" {
					_ = writeLogFrame(conn, generated.LogStreamFrame{Type: logFrameError, Reason: pointer(reason)})
					return
				}
				truncated := handle.Truncated()
				_ = writeLogFrame(conn, generated.LogStreamFrame{Type: logFrameEnd, Truncated: &truncated})
				return
			}
			frameLine := apiLogLine(line)
			if !writeLogFrame(conn, generated.LogStreamFrame{Type: logFrameLine, Line: &frameLine}) {
				return
			}
		}
	}
}

// writeLogFrame encodes and writes one text frame.
func writeLogFrame(conn *websocketConn, frame generated.LogStreamFrame) bool {
	payload, err := json.Marshal(frame)
	if err != nil {
		return false
	}
	return conn.WriteText(payload) == nil
}

// handleListLogSources returns the registered file sources of one node.
func (s *Server) handleListLogSources(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	sources, err := s.cfg.Logs.ListSources(r.Context(), actx.Actor(domain.TransportREST),
		domain.NodeID(r.PathValue("nodeId")))
	if err != nil {
		problem(w, r, err)
		return
	}
	items := make([]generated.LogSource, 0, len(sources))
	for _, source := range sources {
		items = append(items, apiLogSource(source))
	}
	writeJSON(w, http.StatusOK, generated.LogSourceList{Items: items})
}

// handleCreateLogSource registers one file path.
func (s *Server) handleCreateLogSource(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := requireIdempotencyHeader(r); err != nil {
		problem(w, r, err)
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.LogSourceCreateRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	displayName := ""
	if request.DisplayName != nil {
		displayName = *request.DisplayName
	}
	result, err := s.cfg.Logs.CreateSource(r.Context(), actx.Actor(domain.TransportREST),
		domain.NodeID(r.PathValue("nodeId")), app.LogSourceCreateInput{
			Kind:           domain.LogSourceKind(request.Kind),
			Target:         request.Target,
			DisplayName:    displayName,
			IdempotencyKey: r.Header.Get(idempotencyKeyHeader),
		})
	if err != nil {
		problem(w, r, err)
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, apiLogSource(result.Value))
}

// handleDeleteLogSource removes one registration.
func (s *Server) handleDeleteLogSource(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := requireIdempotencyHeader(r); err != nil {
		problem(w, r, err)
		return
	}
	if err := s.cfg.Logs.DeleteSource(r.Context(), actx.Actor(domain.TransportREST),
		domain.NodeID(r.PathValue("nodeId")), r.PathValue("sourceId"), r.Header.Get(idempotencyKeyHeader)); err != nil {
		problem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleClaimLogRequest delivers one leased request to its Agent.
func (s *Server) handleClaimLogRequest(w http.ResponseWriter, r *http.Request) {
	actor, _, ok := s.agentBody(w, r, false)
	if !ok {
		return
	}
	request, err := s.cfg.Logs.ClaimLogRequest(r.Context(), actor)
	if err != nil {
		problem(w, r, err)
		return
	}
	if request == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, generated.AgentLogRequest{
		RequestID: request.ID,
		NodeID:    generated.NodeID(request.NodeID),
		Source:    generated.LogSourceKind(request.Source),
		Target:    request.Target,
		Lines:     int64(request.Lines),
		Since:     request.Since,
		Until:     request.Until,
		Follow:    request.Follow,
		MaxBytes:  int64(request.MaxBytes),
		Deadline:  request.Deadline,
	})
}

// handleSubmitLogChunk accepts one idempotent chunk from an Agent.
func (s *Server) handleSubmitLogChunk(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.AgentLogChunkRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	lines := make([]domain.LogLine, 0, len(request.Lines))
	for _, line := range request.Lines {
		mapped := domain.LogLine{
			Stream:  domain.LogStreamName(line.Stream),
			Message: line.Message,
		}
		if line.Timestamp != nil {
			mapped.Timestamp = *line.Timestamp
		}
		if line.Truncated != nil {
			mapped.Truncated = *line.Truncated
		}
		lines = append(lines, mapped)
	}
	truncated := request.Truncated != nil && *request.Truncated
	reason := ""
	if request.Reason != nil {
		reason = *request.Reason
	}
	failure := ""
	if request.Failure != nil {
		failure = *request.Failure
	}
	ack, err := s.cfg.Logs.SubmitLogChunk(r.Context(), actor, r.PathValue("requestId"), app.LogChunkInput{
		Sequence:  request.Sequence,
		Lines:     lines,
		Done:      request.Done,
		Truncated: truncated,
		Reason:    reason,
		Failure:   failure,
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	out := generated.AgentLogChunkAck{Accepted: ack.Accepted, Canceled: ack.Canceled}
	if ack.RetryAfter > 0 {
		seconds := int64(ack.RetryAfter)
		out.RetryAfterSeconds = &seconds
	}
	writeJSON(w, http.StatusOK, out)
}

// logQueryInput converts a generated request into the application input.
func logQueryInput(request generated.LogQueryRequest) (app.LogQueryInput, error) {
	lines := request.Lines
	if lines < 0 || lines > domain.MaxLogLines {
		return app.LogQueryInput{}, app.NewAuthError(app.AuthCodeValidationFailed, "the line count is outside the accepted bound")
	}
	input := app.LogQueryInput{
		Source: domain.LogSourceKind(request.Source),
		Lines:  int(lines),
		Since:  request.Since,
		Until:  request.Until,
	}
	if request.Target != nil {
		input.Target = *request.Target
	}
	if request.SourceID != nil {
		input.SourceID = *request.SourceID
	}
	if request.MaxBytes != nil {
		if *request.MaxBytes < 0 || *request.MaxBytes > domain.MaxLogBytes {
			return app.LogQueryInput{}, app.NewAuthError(app.AuthCodeValidationFailed, "max_bytes is outside the accepted bound")
		}
		input.MaxBytes = int(*request.MaxBytes)
	}
	return input, nil
}

// logQueryInputFromQuery parses the stream endpoint's query parameters.
func logQueryInputFromQuery(r *http.Request) (app.LogQueryInput, error) {
	query := r.URL.Query()
	input := app.LogQueryInput{
		Source:   domain.LogSourceKind(strings.TrimSpace(query.Get("source"))),
		Target:   strings.TrimSpace(query.Get("target")),
		SourceID: strings.TrimSpace(query.Get("source_id")),
	}
	if raw := strings.TrimSpace(query.Get("lines")); raw != "" {
		lines, err := strconv.Atoi(raw)
		if err != nil || lines < 1 || lines > domain.MaxLogLines {
			return app.LogQueryInput{}, app.NewAuthError(app.AuthCodeValidationFailed, "lines is outside the accepted bound")
		}
		input.Lines = lines
	}
	if raw := strings.TrimSpace(query.Get("since")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return app.LogQueryInput{}, app.NewAuthError(app.AuthCodeValidationFailed, "since is not an RFC 3339 instant")
		}
		input.Since = &parsed
	}
	if raw := strings.TrimSpace(query.Get("until")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return app.LogQueryInput{}, app.NewAuthError(app.AuthCodeValidationFailed, "until is not an RFC 3339 instant")
		}
		input.Until = &parsed
	}
	return input, nil
}

// checkWebSocketOrigin applies the browser origin rule to a WebSocket upgrade.
//
// The common middleware deliberately exempts GET from the origin check. A WebSocket upgrade
// is a GET, but it establishes a long-lived authenticated channel, so the Origin header that
// a browser always sends is checked here. A non-browser client with no Origin is accepted on
// the same terms as the CLI.
func (s *Server) checkWebSocketOrigin(r *http.Request) error {
	if value := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); value == "cross-site" {
		return app.NewAuthError(app.AuthCodePermissionDenied, "cross-site WebSocket upgrades are not accepted")
	}
	origin := strings.TrimSuffix(strings.TrimSpace(r.Header.Get("Origin")), "/")
	if origin == "" {
		return nil
	}
	if !strings.EqualFold(origin, s.requestOrigin(r)) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the WebSocket origin is not accepted")
	}
	return nil
}

// apiLogQueryResult maps the domain result onto the contract DTO.
func apiLogQueryResult(result domain.LogResult) generated.LogQueryResult {
	lines := make([]generated.LogLine, 0, len(result.Lines))
	for _, line := range result.Lines {
		lines = append(lines, apiLogLine(line))
	}
	out := generated.LogQueryResult{
		NodeID:    generated.NodeID(result.NodeID),
		Source:    generated.LogSourceKind(result.Source),
		Lines:     lines,
		Truncated: result.Truncated,
		Bytes:     int64(result.Bytes),
		StartedAt: result.StartedAt,
		EndedAt:   result.EndedAt,
	}
	if result.Target != "" {
		out.Target = pointer(result.Target)
	}
	return out
}

// apiLogLine maps one line.
func apiLogLine(line domain.LogLine) generated.LogLine {
	out := generated.LogLine{
		Stream:  generated.LogStreamName(line.Stream),
		Message: line.Message,
	}
	if !line.Timestamp.IsZero() {
		observed := line.Timestamp
		out.Timestamp = &observed
	}
	if line.Truncated {
		truncated := true
		out.Truncated = &truncated
	}
	return out
}

// apiLogSource maps one registered source.
func apiLogSource(source domain.LogSource) generated.LogSource {
	out := generated.LogSource{
		ID:          source.ID,
		NodeID:      generated.NodeID(source.NodeID),
		Kind:        generated.LogSourceKind(source.Kind),
		Target:      source.Target,
		DisplayName: source.DisplayName,
		CreatedAt:   source.CreatedAt,
	}
	if source.CreatedBy != "" {
		createdBy := generated.UserID(source.CreatedBy)
		out.CreatedBy = &createdBy
	}
	return out
}
