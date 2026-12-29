package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
)

type observationReads struct {
	app.DriftService
	app.WatchtowerService
	denied error
	drift  app.DriftFilter
	update app.WatchtowerFilter
	page   app.PageRequest
	calls  int
	active bool
}

func (o *observationReads) ListDrifts(_ context.Context, actor app.Actor, filter app.DriftFilter, page app.PageRequest) (app.ListResult[domain.DriftRecord], error) {
	o.calls++
	o.drift, o.page = filter, page
	if actor.Principal.ID != routeUserID {
		return app.ListResult[domain.DriftRecord]{}, app.NewAuthError(app.AuthCodePermissionDenied, "unexpected actor")
	}
	return app.ListResult[domain.DriftRecord]{
		Items: []domain.DriftRecord{{NodeID: routeNodeID, ResourceKey: "web", State: domain.DriftStateActive}},
		Page:  app.Page{Limit: page.Limit, HasMore: true, NextCursor: "next"},
	}, o.denied
}

func (o *observationReads) GetStatus(_ context.Context, actor app.Actor, id domain.NodeID) (domain.WatchtowerStatus, error) {
	o.calls++
	if actor.Principal.ID != routeUserID || id != routeNodeID {
		return domain.WatchtowerStatus{}, app.NewAuthError(app.AuthCodePermissionDenied, "unexpected actor or node")
	}
	if o.active {
		return domain.WatchtowerStatus{NodeID: id, State: "running", InstanceCount: 1}, nil
	}
	return domain.WatchtowerStatus{NodeID: id, State: "not_installed"}, o.denied
}

func (o *observationReads) ListInstances(context.Context, app.Actor, domain.NodeID) ([]domain.WatchtowerInstance, error) {
	o.calls++
	if o.active {
		return []domain.WatchtowerInstance{{ContainerID: "monitor", VersionKnown: true}}, nil
	}
	return nil, nil
}

func (o *observationReads) ListUpdates(_ context.Context, _ app.Actor, filter app.WatchtowerFilter, page app.PageRequest) (app.ListResult[domain.WatchtowerUpdate], error) {
	o.calls++
	o.update, o.page = filter, page
	if o.active {
		return app.ListResult[domain.WatchtowerUpdate]{
			Items: []domain.WatchtowerUpdate{{
				UpdateID: "update", WatchtowerContainerID: "monitor", ContainerResourceID: "web",
				Outcome: domain.WatchtowerOutcomeFailed, EventID: "event", AuditSequence: 17,
			}},
			Page: app.Page{Limit: page.Limit, HasMore: true, NextCursor: "later"},
		}, nil
	}
	if page.Limit == 0 {
		page.Limit = 50
	}
	return app.ListResult[domain.WatchtowerUpdate]{Page: app.Page{Limit: page.Limit}}, nil
}

func TestRouteContractNodeObservations(t *testing.T) {
	t.Parallel()
	reads := &observationReads{}
	auth := planRouteAuth{ctx: app.AuthContext{User: domain.User{ID: routeUserID, Role: domain.RoleOwner}}}
	server, err := httpapi.New(auth, routeSetup{}, routeOIDC{}, httpapi.Config{
		Discovery: struct{ app.DiscoveryService }{},
		Services:  app.Services{Drift: reads, Watchtower: reads},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, session bool, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/"+routeNodeID+"/"+path, nil)
		if session {
			req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "test-session"})
		}
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != want || rec.Header().Get("X-Request-Id") == "" {
			t.Fatalf("%s returned %d, want %d with request ID", path, rec.Code, want)
		}
		return rec.Body.Bytes()
	}
	for _, path := range []string{"drift", "watchtower"} {
		before := reads.calls
		get(path, false, http.StatusUnauthorized)
		for _, raw := range []string{"bad", "-1", "0", "201"} {
			get(path+"?limit="+raw, true, http.StatusUnprocessableEntity)
		}
		if reads.calls != before {
			t.Fatal("invalid request reached the service")
		}
		reads.denied = app.NewAuthError(app.AuthCodeNotFound, "node not found")
		get(path, true, http.StatusNotFound)
		if reads.calls != before+1 {
			t.Fatal("continued reading after scope denial")
		}
		reads.denied = nil
	}
	var drift generated.NodeDriftPage
	body := get("drift?kind=a,b&kind=c&state=active&classification=expected_change&resource_key=web&order=desc&limit=200&cursor=prev", true, http.StatusOK)
	if err := json.Unmarshal(body, &drift); err != nil {
		t.Fatal(err)
	}
	f := reads.drift
	if f.NodeID == nil || *f.NodeID != routeNodeID || !slices.Equal(f.Kinds, []string{"a", "b", "c"}) ||
		!slices.Equal(f.States, []domain.DriftState{domain.DriftStateActive}) || f.ResourceKey != "web" ||
		!slices.Equal(f.Classifications, []string{"expected_change"}) || reads.page.Order != "desc" ||
		reads.page.Cursor != "prev" || reads.page.Limit != 200 || !drift.HasMore ||
		drift.NextCursor == nil || *drift.NextCursor != "next" || drift.Limit != 200 ||
		len(drift.Items) != 1 || drift.Items[0].ResourceKey != "web" || drift.Items[0].Payload == nil {
		t.Fatal("drift filters or response did not round trip")
	}
	var watch generated.NodeWatchtower
	body = get("watchtower?outcome=failed&container_resource_id=web&cursor=prev", true, http.StatusOK)
	if err := json.Unmarshal(body, &watch); err != nil {
		t.Fatal(err)
	}
	u := reads.update
	if u.NodeID == nil || *u.NodeID != routeNodeID || u.Outcome != "failed" || u.ContainerResourceID != "web" ||
		reads.page.Cursor != "prev" || reads.page.Limit != 0 || watch.Status.State != "not_installed" || watch.Updates.Limit != 50 ||
		watch.Instances == nil || watch.Updates.Items == nil || len(watch.Instances)+len(watch.Updates.Items) != 0 {
		t.Fatal("watchtower filters, status or empty arrays did not round trip")
	}
	reads.active = true
	body = get("watchtower?limit=1", true, http.StatusOK)
	var active generated.NodeWatchtower
	if err := json.Unmarshal(body, &active); err != nil {
		t.Fatal(err)
	}
	page := active.Updates
	if active.Status.InstanceCount != 1 || len(active.Instances) != 1 || !active.Instances[0].VersionKnown ||
		len(page.Items) != 1 || page.Limit != 1 || !page.HasMore || page.NextCursor == nil || *page.NextCursor != "later" {
		t.Fatal("watchtower inventory or page metadata lost")
	}
	item := page.Items[0]
	if item.WatchtowerContainerID == nil || *item.WatchtowerContainerID != active.Instances[0].ContainerID ||
		item.ContainerResourceID == nil || *item.ContainerResourceID != "web" || item.Outcome != "failed" ||
		item.EventID != "event" || item.AuditSequence != 17 || item.UpdateID != "update" {
		t.Fatal("watchtower update lost its instance, target or audit correlation")
	}
}
