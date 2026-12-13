package ratelimit_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/ratelimit"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time { return c.now }

func newLimiter(t *testing.T, config ratelimit.Config, clock *fakeClock) *ratelimit.Limiter {
	t.Helper()
	config.Now = clock.Now
	limiter, err := ratelimit.New(config)
	if err != nil {
		t.Fatalf("build limiter: %v", err)
	}
	return limiter
}

func agentActor(id string) app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: id},
	}
}

func ownerActor(id string) app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: id},
		Role:      domain.RoleOwner,
	}
}

func TestReadAndWriteBudgetsAreSeparate(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 2, Burst: 2},
		Write:       ratelimit.Limits{PerMinute: 1, Burst: 1},
		GlobalRead:  ratelimit.Limits{PerMinute: 100, Burst: 100},
		GlobalWrite: ratelimit.Limits{PerMinute: 100, Burst: 100},
		SystemRead:  ratelimit.Limits{PerMinute: 100, Burst: 100},
		SystemWrite: ratelimit.Limits{PerMinute: 100, Burst: 100},
	}, clock)
	actor := agentActor("agent-1")
	for i := 0; i < 2; i++ {
		decision, err := limiter.Allow(context.Background(), actor, mcp.RateClassRead)
		if err != nil || !decision.Allowed {
			t.Fatalf("read %d = %+v, %v", i, decision, err)
		}
	}
	if decision, _ := limiter.Allow(context.Background(), actor, mcp.RateClassRead); decision.Allowed {
		t.Fatal("a third read was allowed with a burst of two")
	}
	if decision, _ := limiter.Allow(context.Background(), actor, mcp.RateClassWrite); !decision.Allowed {
		t.Fatal("the write budget was consumed by reads")
	}
	if decision, _ := limiter.Allow(context.Background(), actor, mcp.RateClassWrite); decision.Allowed {
		t.Fatal("a second write was allowed with a burst of one")
	}
}

func TestBurstThenRetryAfter(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 60, Burst: 2},
		Write:       ratelimit.Limits{PerMinute: 60, Burst: 2},
		GlobalRead:  ratelimit.Limits{PerMinute: 600, Burst: 600},
		GlobalWrite: ratelimit.Limits{PerMinute: 600, Burst: 600},
		SystemRead:  ratelimit.Limits{PerMinute: 600, Burst: 600},
		SystemWrite: ratelimit.Limits{PerMinute: 600, Burst: 600},
	}, clock)
	actor := agentActor("agent-retry")
	for i := 0; i < 2; i++ {
		if decision, _ := limiter.Allow(context.Background(), actor, mcp.RateClassRead); !decision.Allowed {
			t.Fatalf("burst request %d denied", i)
		}
	}
	denied, err := limiter.Allow(context.Background(), actor, mcp.RateClassRead)
	if err != nil {
		t.Fatalf("rate limit: %v", err)
	}
	if denied.Allowed || denied.RetryAfterSeconds != 1 {
		t.Fatalf("decision = %+v, want denied with Retry-After 1", denied)
	}
	clock.now = clock.now.Add(time.Second)
	if decision, _ := limiter.Allow(context.Background(), actor, mcp.RateClassRead); !decision.Allowed {
		t.Fatal("the bucket did not refill after Retry-After")
	}
}

func TestPerPrincipalIsolation(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 1, Burst: 1},
		Write:       ratelimit.Limits{PerMinute: 1, Burst: 1},
		GlobalRead:  ratelimit.Limits{PerMinute: 100, Burst: 100},
		GlobalWrite: ratelimit.Limits{PerMinute: 100, Burst: 100},
		SystemRead:  ratelimit.Limits{PerMinute: 100, Burst: 100},
		SystemWrite: ratelimit.Limits{PerMinute: 100, Burst: 100},
	}, clock)
	first := agentActor("agent-a")
	second := agentActor("agent-b")
	if decision, _ := limiter.Allow(context.Background(), first, mcp.RateClassRead); !decision.Allowed {
		t.Fatal("first principal denied")
	}
	if decision, _ := limiter.Allow(context.Background(), first, mcp.RateClassRead); decision.Allowed {
		t.Fatal("first principal exceeded its burst")
	}
	if decision, _ := limiter.Allow(context.Background(), second, mcp.RateClassRead); !decision.Allowed {
		t.Fatal("the second principal was affected by the first principal's bucket")
	}
}

func TestOwnerBypassesOrdinaryQuotaButNotSystemOverload(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 1, Burst: 1},
		Write:       ratelimit.Limits{PerMinute: 1, Burst: 1},
		GlobalRead:  ratelimit.Limits{PerMinute: 1, Burst: 1},
		GlobalWrite: ratelimit.Limits{PerMinute: 1, Burst: 1},
		SystemRead:  ratelimit.Limits{PerMinute: 2, Burst: 2},
		SystemWrite: ratelimit.Limits{PerMinute: 2, Burst: 2},
	}, clock)
	owner := ownerActor("owner-1")
	for i := 0; i < 2; i++ {
		if decision, _ := limiter.Allow(context.Background(), owner, mcp.RateClassRead); !decision.Allowed {
			t.Fatalf("owner request %d was denied by an ordinary quota", i)
		}
	}
	decision, err := limiter.Allow(context.Background(), owner, mcp.RateClassRead)
	if err != nil {
		t.Fatalf("rate limit: %v", err)
	}
	if decision.Allowed {
		t.Fatal("the owner bypassed the system-overload ceiling")
	}
}

func TestGlobalQuotaAppliesAcrossPrincipals(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 100, Burst: 100},
		Write:       ratelimit.Limits{PerMinute: 100, Burst: 100},
		GlobalRead:  ratelimit.Limits{PerMinute: 2, Burst: 2},
		GlobalWrite: ratelimit.Limits{PerMinute: 100, Burst: 100},
		SystemRead:  ratelimit.Limits{PerMinute: 100, Burst: 100},
		SystemWrite: ratelimit.Limits{PerMinute: 100, Burst: 100},
	}, clock)
	for i := 0; i < 2; i++ {
		if decision, _ := limiter.Allow(context.Background(), agentActor("agent-a"), mcp.RateClassRead); !decision.Allowed {
			t.Fatalf("global request %d denied", i)
		}
	}
	if decision, _ := limiter.Allow(context.Background(), agentActor("agent-b"), mcp.RateClassRead); decision.Allowed {
		t.Fatal("the global quota did not apply to a second principal")
	}
	clock.now = clock.now.Add(time.Minute)
	if decision, _ := limiter.Allow(context.Background(), agentActor("agent-b"), mcp.RateClassRead); !decision.Allowed {
		t.Fatal("the global bucket did not refill")
	}
}

func TestBucketMapIsBounded(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 100, Burst: 100},
		Write:       ratelimit.Limits{PerMinute: 100, Burst: 100},
		GlobalRead:  ratelimit.Limits{PerMinute: 10000, Burst: 10000},
		GlobalWrite: ratelimit.Limits{PerMinute: 10000, Burst: 10000},
		SystemRead:  ratelimit.Limits{PerMinute: 10000, Burst: 10000},
		SystemWrite: ratelimit.Limits{PerMinute: 10000, Burst: 10000},
		MaxBuckets:  16,
	}, clock)
	for i := 0; i < 100; i++ {
		if decision, _ := limiter.Allow(context.Background(), agentActor("agent-"+string(rune('a'+i%26))+string(rune('a'+i/26))), mcp.RateClassRead); !decision.Allowed {
			t.Fatalf("request %d denied", i)
		}
	}
	snapshot := limiter.Snapshot()
	if snapshot.Buckets > snapshot.MaxBuckets {
		t.Fatalf("bucket map grew to %d with a ceiling of %d", snapshot.Buckets, snapshot.MaxBuckets)
	}
}

func TestUnknownRateClassIsRejected(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	limiter := newLimiter(t, ratelimit.Config{Preset: ratelimit.PresetLow}, clock)
	if _, err := limiter.Allow(context.Background(), agentActor("agent-1"), mcp.RateClass("undeclared")); err == nil {
		t.Fatal("an undeclared rate class was accepted")
	}
}

func TestConcurrentBurstIsExact(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	const burst = 25
	const requests = 200
	limiter := newLimiter(t, ratelimit.Config{
		Preset:      ratelimit.PresetCustom,
		Read:        ratelimit.Limits{PerMinute: 60, Burst: burst},
		Write:       ratelimit.Limits{PerMinute: 60, Burst: burst},
		GlobalRead:  ratelimit.Limits{PerMinute: 100000, Burst: 100000},
		GlobalWrite: ratelimit.Limits{PerMinute: 100000, Burst: 100000},
		SystemRead:  ratelimit.Limits{PerMinute: 100000, Burst: 100000},
		SystemWrite: ratelimit.Limits{PerMinute: 100000, Burst: 100000},
	}, clock)
	actor := agentActor("agent-concurrent")
	var allowed atomic.Int64
	var denied atomic.Int64
	var wait sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < requests; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			decision, err := limiter.Allow(context.Background(), actor, mcp.RateClassRead)
			if err != nil {
				t.Errorf("Allow: %v", err)
				return
			}
			if decision.Allowed {
				allowed.Add(1)
			} else {
				denied.Add(1)
			}
		}()
	}
	close(start)
	wait.Wait()
	if allowed.Load() != burst {
		t.Fatalf("allowed = %d, want exactly %d", allowed.Load(), burst)
	}
	if denied.Load() != requests-burst {
		t.Fatalf("denied = %d, want %d", denied.Load(), requests-burst)
	}
	if snapshot := limiter.Snapshot(); snapshot.Buckets > snapshot.MaxBuckets {
		t.Fatalf("bucket map = %d with ceiling %d", snapshot.Buckets, snapshot.MaxBuckets)
	}
}
