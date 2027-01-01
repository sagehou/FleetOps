package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

func TestHumanRESTRejectsBearerAndMixedCredentials(t *testing.T) {
	server, service, clock := newTestServer(t)
	owner := setupOwnerHTTP(t, server, service, clock)
	cases := []struct {
		name          string
		cookie        string
		authorization string
	}{
		{"cookie only", owner.sessionCookie, ""},
		{"bearer only", "", "Bearer synthetic"},
		{"cookie and bearer", owner.sessionCookie, "Bearer synthetic"},
		{"cookie and invalid authorization", owner.sessionCookie, "Basic invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/auth/session", nil)
			request.Host = "fleetops.test"
			if tc.cookie != "" {
				request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: tc.cookie})
			}
			if tc.authorization != "" {
				request.Header.Set("Authorization", tc.authorization)
			}
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, request)
			result := recorder.Result()
			defer result.Body.Close()
			if tc.name == "cookie only" {
				if result.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", result.StatusCode)
				}
				return
			}
			if result.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", result.StatusCode)
			}
			var problem generated.Problem
			if err := json.NewDecoder(result.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if string(problem.Code) != "session_expired" {
				t.Fatalf("problem code = %q, want session_expired", problem.Code)
			}
		})
	}
}
