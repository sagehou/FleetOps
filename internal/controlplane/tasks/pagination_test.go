package tasks_test

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestTaskPaginationAcrossTiedTimes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	actor := operator()
	const count = 403
	ids := make([]string, count)
	times := make([]time.Time, count)
	for i := range ids {
		ids[i] = fmt.Sprintf("aaaa0000-0000-4000-8000-%012d", i)
		times[i] = testNow
	}
	// Bracket 401 ties with timestamps whose IDs sort in the other direction.
	ids[0], ids[count-1] = ids[count-1], ids[0]
	times[0] = testNow.Add(-time.Nanosecond)
	times[count-1] = testNow.Add(time.Nanosecond)
	err := h.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		for n := range count {
			i := n * 17 % count
			task, err := domain.NewTask(ids[i], domain.OperationSystemdRestart, contract.RiskLevelHigh, actor.Principal, times[i])
			if err != nil {
				return err
			}
			task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
			expires := testNow.Add(time.Hour)
			task.ExpiresAt = &expires
			if err := repos.Tasks().CreateTask(ctx, *task); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range []string{"asc", "desc"} {
		want := slices.Clone(ids)
		if order == "desc" {
			slices.Reverse(want)
		}
		for _, size := range []int{1, 200} {
			request := app.PageRequest{Order: order, Limit: size}
			for offset := 0; offset < count; offset += size {
				result, err := h.engine.ListTasks(ctx, actor, app.TaskFilter{}, request)
				if err != nil {
					t.Fatal(err)
				}
				end := min(offset+size, count)
				more := end < count
				if len(result.Items) != end-offset || result.Page.HasMore != more || (result.Page.NextCursor != "") != more {
					t.Fatalf("wrong %s page at offset %d, size %d", order, offset, size)
				}
				for i, row := range result.Items {
					if row.ID != want[offset+i] {
						t.Fatalf("%s position %d: got %s, want %s", order, offset+i, row.ID, want[offset+i])
					}
				}
				request.Cursor = result.Page.NextCursor
			}
		}
	}
}

func TestTaskCursorRetryAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var cfg tasks.Config
	h := newHarnessWith(t, func(c *tasks.Config) { cfg = *c })
	actor := operator()
	for i := range 4 {
		id := fmt.Sprintf("bbbb0000-0000-4000-8000-%012d", i)
		task, err := domain.NewTask(id, domain.OperationSystemdRestart, contract.RiskLevelHigh, actor.Principal, testNow)
		if err != nil {
			t.Fatal(err)
		}
		task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
		expires := testNow.Add(time.Hour)
		task.ExpiresAt = &expires
		if err := h.store.Tasks().CreateTask(ctx, *task); err != nil {
			t.Fatal(err)
		}
	}
	first, err := h.engine.ListTasks(ctx, actor, app.TaskFilter{}, app.PageRequest{Limit: 1})
	if err != nil || !first.Page.HasMore || first.Page.NextCursor == "" {
		t.Fatalf("missing continuation: %v", err)
	}
	req := app.PageRequest{Limit: 2, Cursor: first.Page.NextCursor}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			page, err := h.engine.ListTasks(ctx, actor, app.TaskFilter{}, req)
			if err != nil || len(page.Items) != 2 || !page.Page.HasMore ||
				page.Items[0].ID != "bbbb0000-0000-4000-8000-000000000001" ||
				page.Items[1].ID != "bbbb0000-0000-4000-8000-000000000002" {
				t.Errorf("unexpected retry result: %v", err)
			}
		})
	}
	group.Wait()
	reject := func(engine *tasks.Service, caller app.Actor, filter app.TaskFilter) {
		t.Helper()
		page, err := engine.ListTasks(ctx, caller, filter, req)
		problem, ok := app.AsAuthError(err)
		if !ok || problem.Status != 422 || problem.Field != "cursor" || problem.Code != app.AuthCodeValidationFailed ||
			len(page.Items) != 0 || page.Page.NextCursor != "" {
			t.Fatalf("expected invalid continuation, got %v", err)
		}
	}
	other := actor
	other.Principal.ID = "11111111-1111-4111-8111-222222222222"
	reject(h.engine, other, app.TaskFilter{})
	reject(h.engine, actor, app.TaskFilter{From: &testNow})
	reject(h.engine, actor, app.TaskFilter{Statuses: []domain.TaskStatus{contract.TaskStatusQueued}})
	restarted, err := tasks.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reject(restarted, actor, app.TaskFilter{})
	h.clock.Advance(15 * time.Minute)
	reject(h.engine, actor, app.TaskFilter{})
}
