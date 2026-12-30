package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Change the same session's effective grants between requests. The HTTP routes,
// authorization, paging, audit writer and task store are the production ones.
type taskReadSession struct {
	app.AuthService
	current app.AuthContext
}

func (s *taskReadSession) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return s.current, nil
}

func TestTaskReadScopeBeforePagination(t *testing.T) {
	c := newCase(t, "task-read-scope-before-pagination", "authz", "#124", "identity.4",
		"task list pages and individual reads require all current target grants")
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	c.NoError(err, "open store")
	defer func() { _ = store.Close() }()
	_, err = store.Migrate(ctx)
	c.NoError(err, "migrate")
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store})
	c.NoError(err, "build audit service")
	engine, err := tasks.New(tasks.Config{Store: store, Tx: store, ReadTx: store, AuditTx: audit})
	c.NoError(err, "build task engine")
	auth, err := authsvc.New(store, authsvc.Config{Audit: audit})
	c.NoError(err, "build denial recorder")
	const userID = "11111111-1111-4111-8111-111111111111"
	session := &taskReadSession{AuthService: auth, current: app.AuthContext{
		User: domain.User{
			ID: userID, Username: "reader", Role: domain.RoleViewer, Status: domain.UserStatusActive,
			Scopes: []domain.ResourceScope{domain.InstanceScope()},
		},
		Session: domain.Session{ID: "task-reader", UserID: userID},
	}}
	handler, err := httpapi.New(session, auth, auth, httpapi.Config{Tasks: engine, Plans: engine, Denials: auth})
	c.NoError(err, "build handler")

	a := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: "22222222-2222-4222-8222-222222222222"}
	b := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: "33333333-3333-4333-8333-333333333333"}
	// Mixed tasks before, between and after the two visible tasks exercise
	// both the SQL row limit and its extra row used to produce has_more.
	targets := [][]domain.ResourceScope{{a, b}, {a}, {b}, {b, a}, {a}, {a, b}}
	ids := make([]string, len(targets))
	now := time.Now().UTC().Add(-time.Minute)
	for _, scope := range []domain.ResourceScope{a, b} {
		node, err := domain.NewNode(scope.ID, "node-"+scope.ID[:4], now)
		c.NoError(err, "build node")
		c.NoError(node.ApplyTrigger("enrollment_completed", now), "activate node")
		c.NoError(store.Nodes().CreateNode(ctx, *node), "create node")
	}
	for i, scopes := range targets {
		ids[i] = fmt.Sprintf("bbbb0000-0000-4000-8000-%012d", i)
		task, err := domain.NewTask(ids[i], "systemd.restart", contract.RiskLevelHigh,
			domain.Principal{Kind: contract.PrincipalKindUser, ID: userID}, now)
		c.NoError(err, "build task")
		task.Targets = scopes
		expires := now.Add(time.Hour)
		task.ExpiresAt = &expires
		c.NoError(store.Tasks().CreateTask(ctx, *task), "store task")
	}

	get := func(suffix string, want int) []byte {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tasks"+suffix, nil)
		req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "task-reader"})
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		c.Require(resp.Code == want, "task read returned %d, want %d", resp.Code, want)
		return resp.Body.Bytes()
	}
	list := func(query string) generated.TaskList {
		var page generated.TaskList
		c.NoError(json.Unmarshal(get("?limit=1"+query, http.StatusOK), &page), "decode task page")
		return page
	}
	session.current.EffectiveScopes = []domain.ResourceScope{a, b}
	all := list("")
	c.Require(len(all.Items) == 1 && string(all.Items[0].ID) == ids[0] && all.PageInfo.NextCursor != nil,
		"reader with both grants should see the first mixed task")
	get("/"+ids[0], http.StatusOK)
	cursor := string(*all.PageInfo.NextCursor)
	for _, order := range []string{"asc", "desc"} {
		next := ""
		for i := range ids {
			index := i
			if order == "desc" {
				index = len(ids) - i - 1
			}
			page := list("&order=" + order + next)
			more := i < len(ids)-1
			c.Require(len(page.Items) == 1 && string(page.Items[0].ID) == ids[index] &&
				page.PageInfo.HasMore == more && (page.PageInfo.NextCursor != nil) == more,
				"wrong %s page at position %d for tied times", order, i)
			if more {
				next = "&cursor=" + url.QueryEscape(string(*page.PageInfo.NextCursor))
			}
		}
	}
	c.Step("six equal timestamps traversed once each in both directions")
	legacy := base64.RawURLEncoding.EncodeToString([]byte(now.Format("2006-01-02T15:04:05.000000000Z")))
	modified := "A" + cursor[1:]
	if modified == cursor {
		modified = "B" + cursor[1:]
	}
	for _, raw := range []string{"", "unknown", "%zz", "bad;value", modified, legacy, strings.Repeat("x", 513),
		cursor + "&order=desc", cursor + "&node_id=" + a.ID, cursor + "&cursor=" + cursor} {
		body := get("?cursor="+raw, http.StatusUnprocessableEntity)
		var problem generated.Problem
		c.NoError(json.Unmarshal(body, &problem), "decode cursor error")
		c.Require(string(problem.Code) == app.AuthCodeValidationFailed && problem.Status == 422 &&
			problem.Recovery != nil && *problem.Recovery == "refresh_cursor" &&
			len(problem.InvalidParams) == 1 && problem.InvalidParams[0].Name == "cursor" &&
			!strings.Contains(string(body), cursor) && !strings.Contains(string(body), ids[0]),
			"invalid cursor must return a safe refresh hint")
	}
	c.Step("ten invalid continuations returned 422 validation_failed with refresh_cursor")
	session.current.EffectiveScopes = []domain.ResourceScope{a}
	afterChange := list("&cursor=" + url.QueryEscape(string(*all.PageInfo.NextCursor)))
	c.Require(len(afterChange.Items) == 1 && string(afterChange.Items[0].ID) == ids[1], "wrong page after scope change")
	for i, id := range ids {
		if i == 1 || i == 4 {
			get("/"+id, http.StatusOK)
			continue
		}
		denied := string(get("/"+id, http.StatusForbidden))
		c.Require(!strings.Contains(denied, b.ID) && !strings.Contains(denied, `"targets"`), "denial exposed a target")
	}
	c.Step("after scope reduction, two tasks remained readable and four were denied")

	for _, order := range []string{"asc", "desc"} {
		first, last := ids[1], ids[4]
		if order == "desc" {
			first, last = last, first
		}
		query := "&order=" + order + "&node_id=" + a.ID
		page := list(query)
		c.Require(len(page.Items) == 1 && string(page.Items[0].ID) == first &&
			page.PageInfo.HasMore && page.PageInfo.NextCursor != nil, "unexpected first %s page", order)
		page = list(query + "&cursor=" + url.QueryEscape(string(*page.PageInfo.NextCursor)))
		c.Require(len(page.Items) == 1 && string(page.Items[0].ID) == last &&
			!page.PageInfo.HasMore && page.PageInfo.NextCursor == nil, "unexpected last %s page", order)
	}
	hidden := list("&node_id=" + b.ID)
	c.Require(len(hidden.Items) == 0 && !hidden.PageInfo.HasMore && hidden.PageInfo.NextCursor == nil,
		"node filter disclosed hidden tasks")
	session.current.EffectiveScopes = []domain.ResourceScope{}
	empty := list("&cursor=" + url.QueryEscape(string(*all.PageInfo.NextCursor)))
	c.Require(len(empty.Items) == 0 && !empty.PageInfo.HasMore && empty.PageInfo.NextCursor == nil,
		"old cursor retained access without grants")
	c.Step("both directions, node filters and existing cursors honored current scope before pagination")

	events, err := store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{}, persistence.Page{Limit: 10})
	c.NoError(err, "read denial audit")
	denials := 0
	for _, event := range events.Items {
		if event.Action == domain.AuditActionAuthorizationDenied && event.Detail["reason"] == "http_403" {
			denials++
		}
	}
	c.Require(denials == 4, "got %d denial audits, want four", denials)
	c.Pass()
}
