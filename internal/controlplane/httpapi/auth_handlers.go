package httpapi

import (
	"net/http"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.setup.Status(r.Context())
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, generated.SetupStatus{
		SetupRequired: status.SetupRequired,
		Initialized:   status.Initialized,
	})
}

func (s *Server) handleSetupBegin(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.SetupBeginRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	email := ""
	if request.Email != nil {
		email = *request.Email
	}
	result, err := s.setup.Begin(r.Context(), app.SetupBeginInput{
		SetupToken:  request.SetupToken,
		Username:    request.Username,
		DisplayName: request.DisplayName,
		Email:       email,
		Password:    request.Password,
		Origin:      s.requestOrigin(r),
		SourceIP:    clientIP(r),
		UserAgent:   r.UserAgent(),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	s.setCookie(w, setupCookieName, result.SetupID, "/api/v1/auth/setup", 15*time.Minute)
	writeJSON(w, http.StatusOK, generated.SetupBeginResult{
		SetupID:    result.SetupID,
		TOTPSecret: result.TOTPSecret,
		OtpauthURI: result.OTPAuthURI,
		ExpiresAt:  result.ExpiresAt,
	})
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(setupCookieName)
	if err != nil || cookie.Value == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "the setup session is invalid"))
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.SetupCompleteRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.setup.Complete(r.Context(), app.SetupCompleteInput{
		SetupID:   request.SetupID,
		Binding:   cookie.Value,
		Code:      request.TOTPCode,
		Origin:    s.requestOrigin(r),
		SourceIP:  clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	s.clearCookie(w, setupCookieName, "/api/v1/auth/setup")
	writeJSON(w, http.StatusOK, generated.SetupCompleteResult{
		User:                   apiUser(result.User),
		RecoveryCodes:          result.RecoveryCodes,
		RecoveryCodesRemaining: int64(result.RecoveryCodesRemaining),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.LoginRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.auth.Login(r.Context(), app.LoginInput{
		Username:  optionalString(request.Username),
		Email:     optionalString(request.Email),
		Password:  request.Password,
		Origin:    s.requestOrigin(r),
		SourceIP:  clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	s.setCookie(w, mfaCookieName, result.ChallengeID, "/api/v1/auth/mfa", 10*time.Minute)
	response := generated.LoginResult{
		MFARequired: true,
		NextStep:    generated.MFANextStep(result.NextStep),
		ChallengeID: result.ChallengeID,
		Methods:     make([]generated.MFAMethod, 0, len(result.Methods)),
		ExpiresAt:   result.ExpiresAt,
	}
	for _, method := range result.Methods {
		response.Methods = append(response.Methods, generated.MFAMethod(method))
	}
	if result.TOTPSecret != "" {
		secret := result.TOTPSecret
		response.TOTPSecret = &secret
	}
	if result.OTPAuthURI != "" {
		uri := result.OTPAuthURI
		response.OtpauthURI = &uri
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(mfaCookieName)
	if err != nil || cookie.Value == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "the challenge is not valid"))
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.MFAVerifyRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.auth.VerifyMFA(r.Context(), app.VerifyMFAInput{
		ChallengeID: request.ChallengeID,
		Binding:     cookie.Value,
		Method:      domain.MFAMethod(request.Method),
		Code:        request.Code,
		Origin:      s.requestOrigin(r),
		SourceIP:    clientIP(r),
		UserAgent:   r.UserAgent(),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	s.setCookie(w, sessionCookieName, result.SessionToken, "/", 0)
	s.clearCookie(w, mfaCookieName, "/api/v1/auth/mfa")
	writeJSON(w, http.StatusOK, apiAuthSession(result))
}

func (s *Server) handleMFAEnrollComplete(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(mfaCookieName)
	if err != nil || cookie.Value == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeUnauthenticated, "the challenge is not valid"))
		return
	}
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.MFAEnrollCompleteRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.auth.CompleteEnrollment(r.Context(), app.CompleteEnrollmentInput{
		ChallengeID: request.ChallengeID,
		Binding:     cookie.Value,
		Code:        request.Code,
		Origin:      s.requestOrigin(r),
		SourceIP:    clientIP(r),
		UserAgent:   r.UserAgent(),
	})
	if err != nil {
		problem(w, r, err)
		return
	}
	s.setCookie(w, sessionCookieName, result.SessionToken, "/", 0)
	s.clearCookie(w, mfaCookieName, "/api/v1/auth/mfa")
	writeJSON(w, http.StatusOK, generated.MFAEnrollCompleteResult{
		Session:                apiAuthSession(result),
		RecoveryCodes:          result.RecoveryCodes,
		RecoveryCodesRemaining: int64(result.RecoveryRemaining),
	})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	result, err := s.auth.CurrentSession(r.Context(), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apiAuthSession(result))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	if err := s.auth.Logout(r.Context(), actx); err != nil {
		problem(w, r, err)
		return
	}
	s.clearCookie(w, sessionCookieName, "/")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.PasswordChangeRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.auth.ChangePassword(r.Context(), actx, request.CurrentPassword, request.NewPassword)
	if err != nil {
		problem(w, r, err)
		return
	}
	s.setCookie(w, sessionCookieName, result.SessionToken, "/", 0)
	writeJSON(w, http.StatusOK, apiAuthSession(result))
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	views, err := s.auth.ListSessions(r.Context(), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	response := generated.SessionList{Items: make([]generated.SessionInfo, 0, len(views))}
	for _, view := range views {
		response.Items = append(response.Items, apiSession(view.Session, view.Current))
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	sessionID := r.PathValue("sessionId")
	if err := s.auth.RevokeSession(r.Context(), actx, sessionID); err != nil {
		problem(w, r, err)
		return
	}
	if sessionID == actx.Session.ID {
		s.clearCookie(w, sessionCookieName, "/")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTOTPEnroll(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	result, err := s.auth.BeginTOTPEnrollment(r.Context(), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, generated.TOTPEnrollment{
		EnrollmentID: result.EnrollmentID,
		Secret:       result.Secret,
		OtpauthURI:   result.OTPAuthURI,
		ExpiresAt:    result.ExpiresAt,
	})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.TOTPConfirmRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if err := s.auth.ConfirmTOTP(r.Context(), actx, request.EnrollmentID, request.Code); err != nil {
		problem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRecoveryCodes(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	result, err := s.auth.RegenerateRecoveryCodes(r.Context(), actx)
	if err != nil {
		problem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, generated.RecoveryCodesResult{
		RecoveryCodes: result.Codes,
		Remaining:     int64(result.Remaining),
	})
}

// optionalString turns an optional generated field into the empty string the service treats as
// absent. Login uses exactly one of username and email; the service rejects both.
func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
