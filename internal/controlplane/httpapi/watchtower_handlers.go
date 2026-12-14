package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Watchtower read handler (#23).
//
// The frozen contract publishes no Watchtower route yet. This read-only adapter exists so the
// production Control Plane actually serves the projection the Agent's events were written into;
// it translates one query into authorized service calls and never decides what an update means.
// The contract owner can replace the provisional shape when the route is published.

type watchtowerResponse struct {
	Status    watchtowerStatusResponse   `json:"status"`
	Instances []watchtowerInstanceRecord `json:"instances"`
	Updates   watchtowerUpdateList       `json:"updates"`
}

type watchtowerStatusResponse struct {
	NodeID        string           `json:"node_id"`
	State         string           `json:"state"`
	Detail        string           `json:"detail,omitempty"`
	InstanceCount int              `json:"instance_count"`
	ObservedAt    domain.Timestamp `json:"observed_at"`
	ReceivedAt    domain.Timestamp `json:"received_at"`
}

type watchtowerInstanceRecord struct {
	ContainerID    string            `json:"container_id"`
	Name           string            `json:"name,omitempty"`
	Image          string            `json:"image,omitempty"`
	Version        string            `json:"version,omitempty"`
	VersionKnown   bool              `json:"version_known"`
	Status         string            `json:"status,omitempty"`
	Health         string            `json:"health,omitempty"`
	ComposeProject string            `json:"compose_project,omitempty"`
	ComposeService string            `json:"compose_service,omitempty"`
	LogFormat      string            `json:"log_format,omitempty"`
	State          string            `json:"state"`
	Detail         string            `json:"detail,omitempty"`
	LastActivityAt *domain.Timestamp `json:"last_activity_at,omitempty"`
	LastScanAt     *domain.Timestamp `json:"last_scan_at,omitempty"`
	ObservedAt     domain.Timestamp  `json:"observed_at"`
	ReceivedAt     domain.Timestamp  `json:"received_at"`
}

type watchtowerUpdateRecord struct {
	UpdateID                    string           `json:"update_id"`
	WatchtowerContainerID       string           `json:"watchtower_container_id,omitempty"`
	WatchtowerName              string           `json:"watchtower_name,omitempty"`
	ContainerKey                string           `json:"container_key,omitempty"`
	ContainerResourceID         string           `json:"container_resource_id,omitempty"`
	PreviousContainerResourceID string           `json:"previous_container_resource_id,omitempty"`
	ContainerName               string           `json:"container_name,omitempty"`
	ComposeProject              string           `json:"compose_project,omitempty"`
	ComposeService              string           `json:"compose_service,omitempty"`
	Image                       string           `json:"image,omitempty"`
	PreviousDigest              string           `json:"previous_digest,omitempty"`
	ImageDigest                 string           `json:"image_digest,omitempty"`
	Outcome                     string           `json:"outcome"`
	Reason                      string           `json:"reason,omitempty"`
	ScanAt                      domain.Timestamp `json:"scan_at"`
	ObservedAt                  domain.Timestamp `json:"observed_at"`
	ReceivedAt                  domain.Timestamp `json:"received_at"`
	EventID                     string           `json:"event_id"`
	AuditSequence               int64            `json:"audit_sequence"`
}

type watchtowerUpdateList struct {
	Items      []watchtowerUpdateRecord `json:"items"`
	HasMore    bool                     `json:"has_more"`
	NextCursor string                   `json:"next_cursor,omitempty"`
	Limit      int                      `json:"limit"`
}

func (s *Server) handleNodeWatchtower(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	nodeID := r.PathValue("nodeId")
	query := r.URL.Query()
	page := app.PageRequest{
		Cursor: strings.TrimSpace(query.Get("cursor")),
	}
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 0 {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed,
				"limit must be a non-negative integer"))
			return
		}
		page.Limit = limit
	}
	status, err := s.cfg.Services.Watchtower.GetStatus(r.Context(),
		actx.Actor(domain.TransportREST), nodeID)
	if err != nil {
		s.cfg.Logger.Warn("watchtower status read failed", "error", err)
		problem(w, r, err)
		return
	}
	instances, err := s.cfg.Services.Watchtower.ListInstances(r.Context(),
		actx.Actor(domain.TransportREST), nodeID)
	if err != nil {
		s.cfg.Logger.Warn("watchtower instance read failed", "error", err)
		problem(w, r, err)
		return
	}
	updates, err := s.cfg.Services.Watchtower.ListUpdates(r.Context(),
		actx.Actor(domain.TransportREST), app.WatchtowerFilter{
			NodeID:              &nodeID,
			Outcome:             strings.TrimSpace(query.Get("outcome")),
			ContainerResourceID: strings.TrimSpace(query.Get("container_resource_id")),
		}, page)
	if err != nil {
		s.cfg.Logger.Warn("watchtower update read failed", "error", err)
		problem(w, r, err)
		return
	}
	response := watchtowerResponse{
		Status:    apiWatchtowerStatus(status),
		Instances: make([]watchtowerInstanceRecord, 0, len(instances)),
		Updates: watchtowerUpdateList{
			Items:      make([]watchtowerUpdateRecord, 0, len(updates.Items)),
			HasMore:    updates.Page.HasMore,
			NextCursor: updates.Page.NextCursor,
			Limit:      updates.Page.Limit,
		},
	}
	for _, instance := range instances {
		response.Instances = append(response.Instances, apiWatchtowerInstance(instance))
	}
	for _, update := range updates.Items {
		response.Updates.Items = append(response.Updates.Items, apiWatchtowerUpdate(update))
	}
	writeJSON(w, http.StatusOK, response)
}

func apiWatchtowerStatus(status domain.WatchtowerStatus) watchtowerStatusResponse {
	return watchtowerStatusResponse{
		NodeID:        status.NodeID,
		State:         status.State,
		Detail:        status.Detail,
		InstanceCount: status.InstanceCount,
		ObservedAt:    status.ObservedAt,
		ReceivedAt:    status.ReceivedAt,
	}
}

func apiWatchtowerInstance(instance domain.WatchtowerInstance) watchtowerInstanceRecord {
	return watchtowerInstanceRecord{
		ContainerID:    instance.ContainerID,
		Name:           instance.Name,
		Image:          instance.Image,
		Version:        instance.Version,
		VersionKnown:   instance.VersionKnown,
		Status:         instance.Status,
		Health:         instance.Health,
		ComposeProject: instance.ComposeProject,
		ComposeService: instance.ComposeService,
		LogFormat:      instance.LogFormat,
		State:          instance.State,
		Detail:         instance.Detail,
		LastActivityAt: instance.LastActivityAt,
		LastScanAt:     instance.LastScanAt,
		ObservedAt:     instance.ObservedAt,
		ReceivedAt:     instance.ReceivedAt,
	}
}

func apiWatchtowerUpdate(update domain.WatchtowerUpdate) watchtowerUpdateRecord {
	return watchtowerUpdateRecord{
		UpdateID:                    update.UpdateID,
		WatchtowerContainerID:       update.WatchtowerContainerID,
		WatchtowerName:              update.WatchtowerName,
		ContainerKey:                update.ContainerKey,
		ContainerResourceID:         update.ContainerResourceID,
		PreviousContainerResourceID: update.PreviousContainerResourceID,
		ContainerName:               update.ContainerName,
		ComposeProject:              update.ComposeProject,
		ComposeService:              update.ComposeService,
		Image:                       update.Image,
		PreviousDigest:              update.PreviousDigest,
		ImageDigest:                 update.ImageDigest,
		Outcome:                     update.Outcome,
		Reason:                      update.Reason,
		ScanAt:                      update.ScanAt,
		ObservedAt:                  update.ObservedAt,
		ReceivedAt:                  update.ReceivedAt,
		EventID:                     update.EventID,
		AuditSequence:               update.AuditSequence,
	}
}
