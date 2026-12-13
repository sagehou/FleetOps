package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Drift read handlers (#22).
//
// The frozen contract does not publish a drift route yet (#3/#40). This read-only adapter exists
// so the production Control Plane actually constructs and serves the service the Agent's events
// are projected into; it translates one query into one authorized service call and never decides
// what drift means. The contract owner can replace the provisional shape when the route is
// published.

type driftListResponse struct {
	Items      []driftRecordResponse `json:"items"`
	HasMore    bool                  `json:"has_more"`
	NextCursor string                `json:"next_cursor,omitempty"`
	Limit      int                   `json:"limit"`
}

type driftRecordResponse struct {
	NodeID             string            `json:"node_id"`
	ResourceKind       string            `json:"resource_kind"`
	ResourceKey        string            `json:"resource_key"`
	ResourceID         *string           `json:"resource_id,omitempty"`
	DisplayName        string            `json:"display_name,omitempty"`
	State              string            `json:"state"`
	ChangeType         string            `json:"change_type"`
	Classification     string            `json:"classification"`
	Severity           string            `json:"severity"`
	FingerprintVersion string            `json:"fingerprint_version"`
	DiffDigest         string            `json:"diff_digest"`
	FieldCount         int               `json:"field_count"`
	OccurrenceCount    int               `json:"occurrence_count"`
	FirstDetectedAt    domain.Timestamp  `json:"first_detected_at"`
	LastDetectedAt     domain.Timestamp  `json:"last_detected_at"`
	ClearedAt          *domain.Timestamp `json:"cleared_at,omitempty"`
	Payload            map[string]any    `json:"payload"`
}

func (s *Server) handleListDrift(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	nodeID := r.PathValue("nodeId")
	filter := app.DriftFilter{NodeID: &nodeID}
	query := r.URL.Query()
	filter.Kinds = commaSeparated(query["kind"])
	filter.Classifications = commaSeparated(query["classification"])
	filter.ResourceKey = strings.TrimSpace(query.Get("resource_key"))
	for _, raw := range commaSeparated(query["state"]) {
		filter.States = append(filter.States, domain.DriftState(raw))
	}
	page := app.PageRequest{
		Cursor: strings.TrimSpace(query.Get("cursor")),
		Order:  strings.TrimSpace(query.Get("order")),
	}
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 0 {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "limit must be a non-negative integer"))
			return
		}
		page.Limit = limit
	}
	result, err := s.cfg.Services.Drift.ListDrifts(r.Context(),
		actx.Actor(domain.TransportREST), filter, page)
	if err != nil {
		s.cfg.Logger.Warn("configuration drift read failed", "error", err)
		problem(w, r, err)
		return
	}
	items := make([]driftRecordResponse, 0, len(result.Items))
	for _, record := range result.Items {
		items = append(items, apiDriftRecord(record))
	}
	writeJSON(w, http.StatusOK, driftListResponse{
		Items:      items,
		HasMore:    result.Page.HasMore,
		NextCursor: result.Page.NextCursor,
		Limit:      result.Page.Limit,
	})
}

func apiDriftRecord(record domain.DriftRecord) driftRecordResponse {
	out := driftRecordResponse{
		NodeID:             record.NodeID,
		ResourceKind:       record.Kind,
		ResourceKey:        record.ResourceKey,
		DisplayName:        record.DisplayName,
		State:              string(record.State),
		ChangeType:         record.ChangeType,
		Classification:     record.Classification,
		Severity:           string(record.Severity),
		FingerprintVersion: record.FingerprintVersion,
		DiffDigest:         record.DiffDigest,
		FieldCount:         record.FieldCount,
		OccurrenceCount:    record.OccurrenceCount,
		FirstDetectedAt:    record.FirstDetectedAt,
		LastDetectedAt:     record.LastDetectedAt,
		ClearedAt:          record.ClearedAt,
		Payload:            record.Payload,
	}
	if record.ResourceID != nil {
		resourceID := *record.ResourceID
		out.ResourceID = &resourceID
	}
	if out.Payload == nil {
		out.Payload = map[string]any{}
	}
	return out
}

// commaSeparated flattens repeated and comma-separated query values while dropping blanks.
func commaSeparated(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}
