package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
)

// problem writes the stable RFC 9457 shape. Detail is a safe English operator message; the client
// localizes from `code`, never from this text.
func problem(w http.ResponseWriter, r *http.Request, err error) {
	authErr, ok := app.AsAuthError(err)
	if !ok {
		authErr = &app.AuthError{Code: app.AuthCodeInternal, Status: 500, Detail: "an internal error occurred"}
	}
	status := authErr.Status
	if status < 400 {
		status = 500
	}
	detail := authErr.Detail
	retryable := status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
	problemBody := generated.Problem{
		Type:      "/problems/" + authErr.Code,
		Title:     titleFor(authErr.Code),
		Status:    int64(status),
		Detail:    &detail,
		Instance:  pointer(r.URL.Path),
		Code:      generated.ErrorCode(authErr.Code),
		RequestID: generated.RequestID(requestID(r)),
		Retryable: &retryable,
	}
	if authErr.Field != "" {
		if authErr.Code == app.AuthCodeValidationFailed && authErr.Field == "cursor" {
			problemBody.Recovery = pointer("refresh_cursor")
		}
		paramCode := authErr.InvalidParamCode
		if paramCode == "" {
			paramCode = "invalid_format"
		}
		problemBody.InvalidParams = []generated.InvalidParam{{
			Name: authErr.Field,
			Code: paramCode,
		}}
	}
	if authErr.RetryAfter > 0 {
		seconds := int64(authErr.RetryAfter.Seconds())
		if seconds < 1 {
			seconds = 1
		}
		problemBody.RetryAfterSeconds = &seconds
		w.Header().Set("Retry-After", fmt.Sprintf("%d", seconds))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	writeJSON(w, status, problemBody)
}

func titleFor(code string) string {
	replacer := strings.NewReplacer("_", " ")
	title := replacer.Replace(code)
	if title == "" {
		return "Error"
	}
	return strings.ToUpper(title[:1]) + title[1:]
}

func pointer(value string) *string { return &value }

func writeJSON(w http.ResponseWriter, status int, value any) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if value == nil {
		return
	}
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

// readBody reads a bounded body and returns the raw bytes so a create operation can hash exactly
// what the client sent for idempotency.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = 64 * 1024
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, app.NewAuthError(app.AuthCodeValidationFailed, "the request body is too large or unreadable")
	}
	return data, nil
}

// decodeBody rejects unknown fields so a typo is a validation error, not a silently ignored field.
func decodeBody(raw []byte, target any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return app.NewAuthError(app.AuthCodeValidationFailed, "a JSON body is required")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return app.NewAuthError(app.AuthCodeValidationFailed, "the request body is not valid JSON")
	}
	if decoder.More() {
		return app.NewAuthError(app.AuthCodeValidationFailed, "the request body contains trailing data")
	}
	return nil
}

func bodyDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func requestID(r *http.Request) string {
	if value := strings.TrimSpace(r.Header.Get("X-Request-Id")); value != "" {
		return sanitizeRequestID(value)
	}
	return uuid.NewString()
}

func sanitizeRequestID(value string) string {
	builder := strings.Builder{}
	for _, r := range value {
		if len(builder.String()) >= 64 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			builder.WriteRune(r)
		}
	}
	if builder.Len() == 0 {
		return uuid.NewString()
	}
	return builder.String()
}

type requestIDKey struct{}

func withRequestID(r *http.Request, id string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id))
}

var errNoSession = app.SessionExpired("the session is not present")
