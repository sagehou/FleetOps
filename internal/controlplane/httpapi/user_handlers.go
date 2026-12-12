package httpapi

import (
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	result, err := s.auth.ListUsers(r.Context(), actx, app.PageRequest{
		Cursor: r.URL.Query().Get("cursor"),
		Limit:  parseLimit(r),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.UserList{
		Items:    make([]generated.User, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, user := range result.Items {
		response.Items = append(response.Items, apiUser(user))
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if strings.TrimSpace(r.Header.Get(idempotencyKeyHeader)) == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeIdempotencyKeyRequired, "an Idempotency-Key header is required for a create"))
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.UserCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	temporary := ""
	if request.TemporaryPassword != nil {
		temporary = *request.TemporaryPassword
	}
	email := ""
	if request.Email != nil {
		email = *request.Email
	}
	result, err := s.auth.CreateUser(r.Context(), actx, app.UserCreateInput{
		Username:          request.Username,
		DisplayName:       request.DisplayName,
		Email:             email,
		Role:              domain.Role(request.Role),
		TemporaryPassword: temporary,
		IdempotencyKey:    r.Header.Get(idempotencyKeyHeader),
		RequestHash:       bodyDigest(raw),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	response := generated.UserCreated{User: apiUser(result.User)}
	if result.TemporaryPassword != "" {
		value := result.TemporaryPassword
		response.TemporaryPassword = &value
	}
	writeJSON(w, http.StatusCreated, response)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.UserPatch
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	patch := app.UserPatchInput{}
	if request.Status != nil {
		status := domain.UserStatus(*request.Status)
		patch.Status = &status
	}
	if request.Role != nil {
		role := domain.Role(*request.Role)
		patch.Role = &role
	}
	user, err := s.auth.UpdateUser(r.Context(), actx, r.PathValue("userId"), patch)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiUser(user))
}

func (s *Server) handleResetUser(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.UserResetRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.auth.ResetUserCredentials(r.Context(), actx, r.PathValue("userId"),
		request.TemporaryPassword, request.Reason)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, generated.UserResetResult{
		User:            apiUser(result.User),
		RevokedSessions: int64(result.RevokedSessions),
	})
}
