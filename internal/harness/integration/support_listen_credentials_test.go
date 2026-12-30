package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Exercise the production credential store and stream refresh wiring. Keep all
// one-time responses out of assertions, including parse and HTTP failure text.
func exerciseListenCredential(ctx context.Context, t *testing.T, c *caseRecorder, browser *acceptanceBrowser, signed *mcpProbe, agentID, base string, kind generated.AgentCredentialKind, id int, body string) {
	t.Helper()
	path := "/api/v1/agents/" + agentID + "/credentials"
	status, raw, err := browser.do(ctx, http.MethodPost, path, generated.AgentCredentialCreate{
		Kind: kind, Name: "listen-" + string(kind),
	}, "")
	c.Require(err == nil && status == http.StatusCreated, "issue %s credential: status %d", kind, status)
	var issued generated.AgentCredentialIssued
	c.Require(json.Unmarshal(raw, &issued) == nil && issued.Credential.ID != "" &&
		issued.Credential.Kind == kind && issued.Secret != "", "invalid %s issue response", kind)

	// A separate client has no browser cookie jar and does not sign requests.
	probe := newAnonymousMCPProbe(base)
	token := issued.Secret
	if kind == generated.AgentCredentialKindOauthClient {
		c.Require(issued.ClientID != nil && issued.Credential.Issuer != nil, "missing OAuth binding")
		request, encodeErr := json.Marshal(generated.OAuthClientCredentialsRequest{
			GrantType: "client_credentials", ClientID: *issued.ClientID,
			Issuer: *issued.Credential.Issuer, ClientSecret: issued.Secret,
		})
		c.Require(encodeErr == nil, "encode client credentials request")
		response := probe.do(ctx, http.MethodPost, "/api/v1/oauth/token", string(request), nil)
		var access generated.OAuthAccessToken
		c.Require(response.status == http.StatusOK && json.Unmarshal(response.payload, &access) == nil &&
			access.AccessToken != "" && access.AccessToken != issued.Secret, "OAuth exchange: status %d", response.status)
		token = access.AccessToken
	}

	// The deadline starts before opening and is shorter than both the 10s idle
	// timeout and 15s lifetime. A natural stream close cannot satisfy this check.
	check, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	headers := mcpHeaders(mock.MCPRevision2026, "subscriptions/listen", "")
	headers["Authorization"] = "Bearer " + token
	stream, err := probe.listen(check, body, headers)
	c.Require(err == nil, "open %s stream", kind)
	defer stream.close()
	ack, heartbeat, err := stream.nextMessage(check)
	c.Require(err == nil && !heartbeat && ack.Method == mcp.NotificationSubscriptionsAcknowledged,
		"missing %s acknowledgement", kind)
	meta, _ := ack.Params["_meta"].(map[string]any)
	c.Require(meta[mcp.SubscriptionIDMetaKey] == float64(id), "wrong %s acknowledgement id", kind)
	_, heartbeat, err = stream.nextMessage(check)
	c.Require(err == nil && heartbeat, "missing %s keep-alive", kind)

	status, _, err = browser.do(check, http.MethodPost, path+"/"+issued.Credential.ID+"/revoke", nil, "")
	c.Require(err == nil && status == http.StatusOK, "revoke %s credential: status %d", kind, status)
	for {
		final, keepAlive, readErr := stream.nextMessage(check)
		c.Require(readErr == nil && check.Err() == nil, "missing timely %s close", kind)
		if keepAlive {
			continue
		}
		closeMeta, _ := final.Result["_meta"].(map[string]any)
		c.Require(final.Method == "" && closeMeta[mcp.SubscriptionIDMetaKey] == float64(id),
			"unexpected %s notification or close id after revocation", kind)
		break
	}
	stream.close()
	reconnect := probe.do(ctx, http.MethodPost, "/mcp", body, headers)
	c.Require(reconnect.status == http.StatusUnauthorized, "revoked %s reconnect: status %d", kind, reconnect.status)
	live := signed.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, id+10, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(live.status == http.StatusOK, "signed Agent after %s revocation: status %d", kind, live.status)
	var envelope mcpEnvelope
	var tools struct {
		Items []json.RawMessage `json:"tools"`
	}
	c.Require(json.Unmarshal(live.payload, &envelope) == nil && envelope.Error == nil &&
		json.Unmarshal(envelope.Result, &tools) == nil && len(tools.Items) > 0,
		"signed Agent lost tool access after %s revocation", kind)
	c.Step("%s credential revocation closed the live subscription, rejected reconnect and preserved signed Agent access", kind)
}
