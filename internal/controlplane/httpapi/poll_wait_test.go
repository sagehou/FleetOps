package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestClaimWaitBoundsAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type outcome struct {
			claim app.TaskClaim
			err   error
		}
		run := func(t *testing.T, wait int64, ctx context.Context, before, after func(*Server, *pollTaskService)) (outcome, int) {
			t.Helper()
			s, actor, svc := pollFixture()
			if before != nil {
				before(s, svc)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/tasks/claim", nil).WithContext(ctx)
			done := make(chan outcome, 1)
			go func() {
				claim, err := s.pollClaim(req, actor, app.ClaimInput{
					AgentID: actor.Principal.ID, WaitSeconds: domain.Seconds(wait),
				})
				done <- outcome{claim: claim, err: err}
			}()
			synctest.Wait()
			if after != nil {
				after(s, svc)
			}
			result := <-done
			return result, svc.calls
		}
		empty := func(t *testing.T, name string, wait int64, wantCalls int) {
			t.Helper()
			start := time.Now()
			got, calls := run(t, wait, context.Background(), nil, nil)
			if time.Since(start) != time.Duration(wait)*time.Second {
				t.Fatalf("%s elapsed %s", name, time.Since(start))
			}
			if got.err != nil || got.claim.Task != nil || calls != wantCalls {
				t.Errorf("%s: claim=%+v err=%v calls=%d, want empty nil error %d calls", name, got.claim, got.err, calls, wantCalls)
			}
		}
		empty(t, "wait 0", 0, 1)
		empty(t, "wait 25", 25, 25)
		empty(t, "wait 60", 60, 60)

		first := &domain.Task{ID: "task-first"}
		got, calls := run(t, 25, context.Background(), func(_ *Server, svc *pollTaskService) {
			svc.result = app.TaskClaim{Task: first}
		}, nil)
		if got.err != nil || got.claim.Task != first || calls != 1 {
			t.Errorf("first-round work: claim=%+v err=%v calls=%d", got.claim, got.err, calls)
		}

		mid := &domain.Task{ID: "task-mid"}
		server, actor, service := pollFixture()
		server.cfg.AgentRefresh = func(context.Context, string) (app.Actor, error) {
			service.result = app.TaskClaim{Task: mid}
			fresh := actor
			fresh.Transport = ""
			fresh.Principal.DisplayName = "refreshed"
			return fresh, nil
		}
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		result, err := server.pollClaim(req, actor, app.ClaimInput{AgentID: actor.Principal.ID, WaitSeconds: 25})
		if err != nil || result.Task != mid || service.calls != 2 ||
			service.actor.Transport != actor.Transport || service.actor.Principal.DisplayName != "refreshed" {
			t.Fatalf("mid-wait work: error %v, calls %d", err, service.calls)
		}

		claimErr := errors.New("claim unavailable")
		got, calls = run(t, 25, context.Background(), func(_ *Server, svc *pollTaskService) {
			svc.err = claimErr
		}, nil)
		if !errors.Is(got.err, claimErr) || calls != 1 {
			t.Errorf("error: err=%v calls=%d, want %v and 1 call", got.err, calls, claimErr)
		}

		ctx, cancel := context.WithCancel(context.Background())
		got, calls = run(t, 25, ctx, nil, func(*Server, *pollTaskService) { cancel() })
		if !errors.Is(got.err, context.Canceled) || calls != 1 {
			t.Errorf("cancel: err=%v calls=%d, want context.Canceled and 1 call", got.err, calls)
		}

		shutdown := make(chan struct{})
		got, calls = run(t, 25, context.Background(), func(s *Server, _ *pollTaskService) {
			s.cfg.ClaimShutdown = shutdown
		}, func(*Server, *pollTaskService) { close(shutdown) })
		if !errors.Is(got.err, context.Canceled) || calls != 1 {
			t.Errorf("shutdown: err=%v calls=%d, want context.Canceled and 1 call", got.err, calls)
		}
	})
}
