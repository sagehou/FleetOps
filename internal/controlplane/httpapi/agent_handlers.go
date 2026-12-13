package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// handleListNodes returns one scope-filtered page.
func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	query := r.URL.Query()
	limit, err := queryLimit(query.Get("limit"))
	if err != nil {
		problem(w, r, err)
		return
	}
	statuses := make([]domain.NodeStatus, 0, len(query["status"]))
	for _, raw := range query["status"] {
		if !contract.NodeLifecycleIsKnown(domain.NodeStatus(raw)) {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the status filter contains an undeclared value"))
			return
		}
		statuses = append(statuses, domain.NodeStatus(raw))
	}
	var groupID *domain.NodeGroupID
	if raw := strings.TrimSpace(query.Get("node_group_id")); raw != "" {
		value := raw
		groupID = &value
	}
	result, err := s.cfg.Nodes.ListNodes(r.Context(), actx.Actor(domain.TransportREST), app.NodeFilter{
		Statuses:    statuses,
		NodeGroupID: groupID,
		Query:       query.Get("q"),
	}, app.PageRequest{Cursor: query.Get("cursor"), Limit: limit, Order: query.Get("order")})
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.NodeList{
		Items:    make([]generated.Node, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, node := range result.Items {
		response.Items = append(response.Items, apiNode(node))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleCreateNode creates a pending draft with Idempotency-Key replay.
func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.NodeCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.cfg.Nodes.CreateNode(r.Context(), actx.Actor(domain.TransportREST), app.NodeCreateInput{
		DisplayName:    request.DisplayName,
		Hostname:       optionalString(request.Hostname),
		NodeGroupID:    optionalNodeGroupID(request.NodeGroupID),
		Tags:           append([]string(nil), request.Tags...),
		IdempotencyKey: r.Header.Get(idempotencyKeyHeader),
	})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusCreated, apiNode(result.Value))
}

// handleGetNode returns one node.
func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	node, err := s.cfg.Nodes.GetNode(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("nodeId"))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiNode(node))
}

// handleListAgents returns one scope-filtered page.
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	query := r.URL.Query()
	limit, err := queryLimit(query.Get("limit"))
	if err != nil {
		problem(w, r, err)
		return
	}
	statuses := make([]domain.AgentIdentityStatus, 0, len(query["status"]))
	for _, raw := range query["status"] {
		if !contract.AgentIdentityLifecycleIsKnown(domain.AgentIdentityStatus(raw)) {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the status filter contains an undeclared value"))
			return
		}
		statuses = append(statuses, domain.AgentIdentityStatus(raw))
	}
	var nodeID *domain.NodeID
	if raw := strings.TrimSpace(query.Get("node_id")); raw != "" {
		value := raw
		nodeID = &value
	}
	result, err := s.cfg.Agents.ListAgents(r.Context(), actx.Actor(domain.TransportREST), app.AgentFilter{
		Statuses: statuses,
		NodeID:   nodeID,
	}, app.PageRequest{Cursor: query.Get("cursor"), Limit: limit, Order: query.Get("order")})
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.AgentIdentityList{
		Items:    make([]generated.AgentIdentity, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, agent := range result.Items {
		response.Items = append(response.Items, apiAgent(agent))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleGetAgent returns one identity.
func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	agent, err := s.cfg.Agents.GetAgent(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("agentId"))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiAgent(agent))
}

// handleListAgentCapabilities returns grants plus the effective scope.
func (s *Server) handleListAgentCapabilities(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	view, err := s.cfg.Agents.ListCapabilities(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("agentId"))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiCapabilityList(view))
}

// handleSetAgentCapabilities replaces the capability set after service-side authorization.
func (s *Server) handleSetAgentCapabilities(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.AgentCapabilityGrant
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if request.Capabilities == nil {
		// A missing field is not the same request as an explicit empty array: the latter
		// revokes every capability, while a malformed body must not silently do so.
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "capabilities is required"))
		return
	}
	capabilities := make([]domain.AgentCapability, 0, len(request.Capabilities))
	for _, item := range request.Capabilities {
		capability := domain.AgentCapability{
			Kind:        domain.AgentCapabilityKind(item.Kind),
			Constraints: make(map[string]string, len(item.Constraints)),
		}
		for key, value := range item.Constraints {
			capability.Constraints[key] = value
		}
		for _, scope := range item.Scope {
			id := ""
			if scope.ScopeID != nil {
				id = *scope.ScopeID
			}
			capability.Scope = append(capability.Scope, domain.ResourceScope{
				Type: domain.ScopeType(scope.ScopeType),
				ID:   id,
			})
		}
		capabilities = append(capabilities, capability)
	}
	view, err := s.cfg.Agents.SetCapabilities(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("agentId"), capabilities)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiCapabilityList(view))
}

// apiCapabilityList maps the service view onto the frozen response schema.
func apiCapabilityList(view app.CapabilityView) generated.AgentCapabilityList {
	response := generated.AgentCapabilityList{
		AgentID:        generated.AgentIdentityID(view.AgentID),
		Capabilities:   make([]generated.AgentCapability, 0, len(view.Capabilities)),
		EffectiveScope: make([]generated.ResourceScope, 0, len(view.EffectiveScope)),
	}
	for _, capability := range view.Capabilities {
		response.Capabilities = append(response.Capabilities, apiCapability(capability, view.GrantedAt))
	}
	for _, scope := range view.EffectiveScope {
		response.EffectiveScope = append(response.EffectiveScope, apiScope(scope))
	}
	return response
}

// handleCreateEnrollment issues a one-time token.
func (s *Server) handleCreateEnrollment(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.EnrollmentCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.cfg.Agents.CreateEnrollment(r.Context(), actx.Actor(domain.TransportREST), app.EnrollmentInput{
		NodeID:           domain.NodeID(request.NodeID),
		ExpiresInSeconds: domain.Seconds(request.ExpiresInSeconds),
		Note:             optionalString(request.Note),
		IdempotencyKey:   r.Header.Get(idempotencyKeyHeader),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusCreated, generated.EnrollmentCreated{
		Enrollment:     apiEnrollment(result.Value.Enrollment),
		BootstrapToken: result.Value.BootstrapToken,
	})
}

// handleSubmitEnrollment is the Agent-facing one-time enrollment.
func (s *Server) handleSubmitEnrollment(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.EnrollmentRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	headerToken := bearerToken(r.Header.Get("Authorization"))
	bodyToken := strings.TrimSpace(request.BootstrapToken)
	if headerToken != "" && bodyToken != "" && headerToken != bodyToken {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the bootstrap token appears in two different forms"))
		return
	}
	token := headerToken
	if token == "" {
		token = bodyToken
	}
	if token == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "a bootstrap token is required"))
		return
	}
	result, err := s.cfg.Agents.CompleteEnrollment(r.Context(), app.EnrollmentCompletion{
		BootstrapToken:   token,
		PublicKey:        request.PublicKey,
		KeyAlgorithm:     domain.AgentKeyAlgorithm(request.KeyAlgorithm),
		AgentVersion:     request.AgentVersion,
		ReportedHostname: optionalString(request.ReportedHostname),
		ReportedPlatform: domainPlatform(request.ReportedPlatform),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, generated.EnrollmentResult{
		Agent: apiAgent(result.Agent),
		Node:  apiNode(result.Node),
	})
}

// handleRevokeAgent revokes an identity immediately.
func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := requireIdempotencyHeader(r); err != nil {
		problem(w, r, err)
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.AgentRevocationRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.cfg.Agents.RevokeAgent(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("agentId"), request.ReasonCode, optionalString(request.ReasonNote))
	if err != nil {
		problem(w, r, err)
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, apiAgent(result.Value))
}

// handleAgentCredentialRotation accepts an Agent-initiated key rotation after the Agent
// request signature authenticated the transport and the body carried proof of possession.
func (s *Server) handleAgentCredentialRotation(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.CredentialRotationRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	var requestedAt domain.Timestamp
	if request.RequestedRotationAt != nil {
		requestedAt = *request.RequestedRotationAt
	}
	result, err := s.cfg.Agents.RotateCredential(r.Context(), actor, r.PathValue("agentId"), app.CredentialRotation{
		CurrentKeySignature: request.CurrentKeySignature,
		NewPublicKey:        request.NewPublicKey,
		NewKeyAlgorithm:     domain.AgentKeyAlgorithm(request.NewKeyAlgorithm),
		RequestedRotationAt: requestedAt,
		IdempotencyKey:      r.Header.Get(idempotencyKeyHeader),
	})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, http.StatusOK, generated.CredentialRotationResult{
		Agent:                 apiAgent(result.Value.Agent),
		SupersededFingerprint: result.Value.SupersededFingerprint,
		OverlapUntil:          result.Value.OverlapUntil,
	})
}

// handleRevokeEnrollment revokes an unused bootstrap token.
func (s *Server) handleRevokeEnrollment(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	enrollment, err := s.cfg.Agents.RevokeEnrollment(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("enrollmentId"))
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiEnrollment(enrollment))
}

func requireIdempotencyHeader(r *http.Request) error {
	key := r.Header.Get(idempotencyKeyHeader)
	if key == "" {
		return app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required")
	}
	if len(key) < 8 || len(key) > 128 {
		return app.NewAuthError(app.AuthCodeValidationFailed, "idempotency key must be between 8 and 128 characters")
	}
	return nil
}

func queryLimit(raw string) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 200 {
		return 0, app.NewAuthError(app.AuthCodeValidationFailed, "limit must be between 1 and 200")
	}
	return value, nil
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

func optionalNodeGroupID(value *generated.NodeGroupID) *domain.NodeGroupID {
	if value == nil || *value == "" {
		return nil
	}
	id := domain.NodeGroupID(*value)
	return &id
}

func domainPlatform(platform *generated.PlatformInfo) domain.PlatformInfo {
	if platform == nil {
		return domain.PlatformInfo{}
	}
	return domain.PlatformInfo{
		OS:             optionalString(platform.OS),
		OSVersion:      optionalString(platform.OSVersion),
		Kernel:         optionalString(platform.Kernel),
		Architecture:   optionalString(platform.Architecture),
		MachineIDHash:  optionalString(platform.MachineIDHash),
		Virtualization: optionalString(platform.Virtualization),
	}
}

func apiNode(node domain.Node) generated.Node {
	out := generated.Node{
		ID:              generated.NodeID(node.ID),
		DisplayName:     node.DisplayName,
		Status:          generated.NodeStatus(node.Status()),
		AgentRegistered: node.AgentRegistered,
		Tags:            append([]string(nil), node.Tags...),
		CreatedAt:       node.CreatedAt,
		UpdatedAt:       node.UpdatedAt,
		RetiredAt:       node.RetiredAt,
		LastHeartbeatAt: node.LastHeartbeatAt,
	}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if node.Hostname != "" {
		hostname := node.Hostname
		out.Hostname = &hostname
	}
	if node.NodeGroupID != nil {
		groupID := generated.NodeGroupID(*node.NodeGroupID)
		out.NodeGroupID = &groupID
	}
	if platform := apiPlatform(node.Platform); platform != nil {
		out.Platform = platform
	}
	if node.ClockSync.Confidence != "" || node.ClockSync.Synchronized {
		offset := node.ClockSync.OffsetSeconds
		out.ClockSync = &generated.ClockSyncState{
			Synchronized:  node.ClockSync.Synchronized,
			OffsetSeconds: &offset,
			Confidence:    node.ClockSync.Confidence,
		}
	}
	return out
}

func apiPlatform(platform domain.PlatformInfo) *generated.PlatformInfo {
	if platform.OS == "" && platform.OSVersion == "" && platform.Kernel == "" &&
		platform.Architecture == "" && platform.MachineIDHash == "" && platform.Virtualization == "" {
		return nil
	}
	out := &generated.PlatformInfo{}
	if platform.OS != "" {
		out.OS = pointer(platform.OS)
	}
	if platform.OSVersion != "" {
		out.OSVersion = pointer(platform.OSVersion)
	}
	if platform.Kernel != "" {
		out.Kernel = pointer(platform.Kernel)
	}
	if platform.Architecture != "" {
		out.Architecture = pointer(platform.Architecture)
	}
	if platform.MachineIDHash != "" {
		out.MachineIDHash = pointer(platform.MachineIDHash)
	}
	if platform.Virtualization != "" {
		out.Virtualization = pointer(platform.Virtualization)
	}
	return out
}

func apiAgent(agent domain.AgentIdentity) generated.AgentIdentity {
	out := generated.AgentIdentity{
		ID:                   generated.AgentIdentityID(agent.ID),
		NodeID:               generated.NodeID(agent.NodeID),
		Status:               generated.AgentIdentityStatus(agent.Status()),
		KeyAlgorithm:         generated.AgentKeyAlgorithm(agent.KeyAlgorithm),
		PublicKeyFingerprint: agent.PublicKeyFingerprint,
		AgentVersion:         agent.AgentVersion,
		Capabilities:         make([]generated.AgentCapability, 0, len(agent.Capabilities)),
		EffectiveScope:       make([]generated.ResourceScope, 0, len(agent.EffectiveScope)),
		LastSeenAt:           agent.LastSeenAt,
		RevokedAt:            agent.RevokedAt,
		CreatedAt:            agent.CreatedAt,
		UpdatedAt:            agent.UpdatedAt,
	}
	if agent.DisplayName != "" {
		out.DisplayName = pointer(agent.DisplayName)
	}
	if !agent.KeyCreatedAt.IsZero() {
		keyCreated := agent.KeyCreatedAt
		out.KeyCreatedAt = &keyCreated
	}
	out.RotationDueAt = agent.RotationDueAt
	if agent.RevocationReason != "" {
		out.RevocationReason = pointer(agent.RevocationReason)
	}
	for _, capability := range agent.Capabilities {
		out.Capabilities = append(out.Capabilities, apiCapability(capability, agent.CreatedAt))
	}
	for _, scope := range agent.EffectiveScope {
		out.EffectiveScope = append(out.EffectiveScope, apiScope(scope))
	}
	return out
}

func apiCapability(capability domain.AgentCapability, grantedAt domain.Timestamp) generated.AgentCapability {
	out := generated.AgentCapability{
		Kind:        generated.AgentCapabilityKind(capability.Kind),
		Status:      generated.AgentCapabilityStatusGranted,
		Scope:       make([]generated.ResourceScope, 0, len(capability.Scope)),
		Constraints: map[string]string{},
		GrantedAt:   grantedAt,
	}
	for _, scope := range capability.Scope {
		out.Scope = append(out.Scope, apiScope(scope))
	}
	for key, value := range capability.Constraints {
		out.Constraints[key] = value
	}
	return out
}

func apiScope(scope domain.ResourceScope) generated.ResourceScope {
	out := generated.ResourceScope{ScopeType: generated.ScopeType(scope.Type)}
	if scope.ID != "" {
		out.ScopeID = pointer(scope.ID)
	}
	return out
}

func apiEnrollment(enrollment domain.Enrollment) generated.Enrollment {
	out := generated.Enrollment{
		ID:                generated.EnrollmentID(enrollment.ID),
		NodeID:            generated.NodeID(enrollment.NodeID),
		Status:            generated.EnrollmentStatus(enrollment.Status()),
		ExpiresAt:         enrollment.ExpiresAt,
		ConsumedAt:        enrollment.ConsumedAt,
		ConsumedByAgentID: nil,
		CreatedAt:         enrollment.CreatedAt,
	}
	if enrollment.ConsumedByAgentID != nil {
		agentID := generated.AgentIdentityID(*enrollment.ConsumedByAgentID)
		out.ConsumedByAgentID = &agentID
	}
	if enrollment.CreatedBy.ID != "" {
		principal := generated.Principal{
			Kind: generated.PrincipalKind(enrollment.CreatedBy.Kind),
			ID:   enrollment.CreatedBy.ID,
		}
		if enrollment.CreatedBy.DisplayName != "" {
			principal.DisplayName = pointer(enrollment.CreatedBy.DisplayName)
		}
		out.CreatedBy = &principal
	}
	return out
}
