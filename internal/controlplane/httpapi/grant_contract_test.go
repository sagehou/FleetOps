package httpapi_test

import (
	"encoding/json"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

func TestRouteContractGrantArrays(t *testing.T) {
	for _, tc := range []struct {
		value generated.AgentGrantsPatch
		want  string
	}{
		{generated.AgentGrantsPatch{ExpectedVersion: 1, Permissions: []string{}}, `{"expected_version":1,"permissions":[]}`},
		{generated.AgentGrantsPatch{ExpectedVersion: 1, Scopes: []generated.ResourceScope{}}, `{"expected_version":1,"scopes":[]}`},
	} {
		raw, err := json.Marshal(tc.value)
		if err != nil || string(raw) != tc.want {
			t.Fatalf("grant change encoded as %s, want %s (err=%v)", raw, tc.want, err)
		}
	}
}
