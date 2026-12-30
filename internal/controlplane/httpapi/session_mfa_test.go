package httpapi

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

func TestSessionMFATimeJSON(t *testing.T) {
	verified := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, session := range []domain.Session{
		{},
		{MFAMethod: domain.MFAMethodTOTP, MFAAt: verified},
	} {
		body, err := json.Marshal(apiSession(session, true))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		value, present := fields["mfa_at"]
		if session.MFAAt.IsZero() {
			if present {
				t.Fatal("unknown verification instant must be omitted")
			}
		} else if string(value) != `"2026-01-02T03:04:05Z"` {
			t.Fatal("local verification instant was lost")
		}
	}
}
