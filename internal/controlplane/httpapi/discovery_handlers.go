package httpapi

import (
	"net/http"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Discovery handlers (#17).
//
// They translate a request into one service call and nothing else: the service owns the
// lifecycle, the permissions and the storage. In particular the handler never inspects a
// state value, so a client cannot reach a state the state machine would refuse.

// handleListDiscoveryDecisions returns the decided projects for one node.
func (s *Server) handleListDiscoveryDecisions(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	decisions, err := s.cfg.Discovery.ListDecisions(r.Context(),
		actx.Actor(domain.TransportREST), domain.NodeID(r.PathValue("nodeId")))
	if err != nil {
		problem(w, r, err)
		return
	}
	items := make([]generated.DiscoveryDecision, 0, len(decisions))
	for _, decision := range decisions {
		items = append(items, apiDiscoveryDecision(decision))
	}
	writeJSON(w, http.StatusOK, generated.DiscoveryDecisionList{Items: items})
}

// handleGetDiscoveryDecision returns one project's decision.
func (s *Server) handleGetDiscoveryDecision(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	decision, err := s.cfg.Discovery.GetDecision(r.Context(),
		actx.Actor(domain.TransportREST), domain.NodeID(r.PathValue("nodeId")), r.PathValue("project"))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiDiscoveryDecision(decision))
}

// handleTransitionDiscovery applies one lifecycle trigger.
func (s *Server) handleTransitionDiscovery(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.DiscoveryTransitionRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	decision, err := s.cfg.Discovery.ApplyTransition(r.Context(),
		actx.Actor(domain.TransportREST), domain.NodeID(r.PathValue("nodeId")),
		r.PathValue("project"), request.Trigger)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiDiscoveryDecision(decision))
}

// apiDiscoveryDecision maps the domain decision onto the contract DTO.
func apiDiscoveryDecision(decision domain.DiscoveryDecision) generated.DiscoveryDecision {
	out := generated.DiscoveryDecision{
		NodeID:    generated.NodeID(decision.NodeID),
		Project:   decision.Project,
		State:     generated.DiscoveryState(decision.State),
		Decided:   decision.DecidedYet,
		DecidedAt: timestampPointer(decision.DecidedAt, decision.DecidedYet),
		UpdatedAt: timestampPointer(decision.UpdatedAt, decision.DecidedYet),
	}
	if decision.DecidedBy != "" {
		decidedBy := generated.UserID(decision.DecidedBy)
		out.DecidedBy = &decidedBy
	}
	return out
}

// timestampPointer omits a zero instant, because an undecided project has no decision instant
// and sending a zero time would claim one exists.
func timestampPointer(value domain.Timestamp, present bool) *domain.Timestamp {
	if !present || value.IsZero() {
		return nil
	}
	copied := value
	return &copied
}
