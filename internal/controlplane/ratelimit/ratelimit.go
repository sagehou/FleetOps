// Package ratelimit enforces the instance and per-principal MCP quotas owned by Issue #37.
//
// The limiter is deliberately in-process: the Control Plane is a single writer and the baseline
// forbids Redis or another shared store without an ADR. Buckets are bounded so a long-running
// process cannot grow its memory with one map entry per arbitrary credential. Read and write
// budgets are independent, an Owner/Admin skips the ordinary per-principal and global quotas, and
// nobody skips the system-overload ceiling.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Preset is a named quota bundle. Explicit limits override the preset field by field.
type Preset string

// Declared presets.
const (
	PresetLow    Preset = "low"
	PresetMedium Preset = "medium"
	PresetHigh   Preset = "high"
	PresetCustom Preset = "custom"
)

// IsKnown reports whether the preset is declared.
func (p Preset) IsKnown() bool {
	switch p {
	case PresetLow, PresetMedium, PresetHigh, PresetCustom:
		return true
	default:
		return false
	}
}

// Limits is one token bucket's refill rate and burst.
type Limits struct {
	// PerMinute is the sustained request rate.
	PerMinute int
	// Burst is the maximum number of requests that may be spent immediately.
	Burst int
}

// Config wires a Limiter.
type Config struct {
	// Preset selects the baseline bundle. The zero value is medium.
	Preset Preset
	// Read and Write override the preset per-principal budgets.
	Read  Limits
	Write Limits
	// GlobalRead and GlobalWrite are the instance-wide ordinary budgets. They apply to every
	// non-privileged principal together, so one Agent cannot consume the whole instance.
	GlobalRead  Limits
	GlobalWrite Limits
	// SystemRead and SystemWrite are the overload ceilings. They apply to every caller,
	// including Owner and Admin, and are the last line of defence.
	SystemRead  Limits
	SystemWrite Limits
	// MaxBuckets bounds the live bucket map. Defaults to 4096.
	MaxBuckets int
	// Now defaults to time.Now().UTC.
	Now func() time.Time
}

// presetBundle is one resolved set of six buckets.
type presetBundle struct {
	read        Limits
	write       Limits
	globalRead  Limits
	globalWrite Limits
	systemRead  Limits
	systemWrite Limits
}

// presets are the published bundles. They are intentionally conservative for a read-only
// surface: a human dashboard and a normal Agent stay far below them, while a runaway loop is
// stopped. Deployments override any field through Config.
var presets = map[Preset]presetBundle{
	PresetLow: {
		read: Limits{PerMinute: 60, Burst: 10}, write: Limits{PerMinute: 12, Burst: 3},
		globalRead: Limits{PerMinute: 600, Burst: 100}, globalWrite: Limits{PerMinute: 120, Burst: 30},
		systemRead: Limits{PerMinute: 1200, Burst: 200}, systemWrite: Limits{PerMinute: 240, Burst: 60},
	},
	PresetMedium: {
		read: Limits{PerMinute: 240, Burst: 40}, write: Limits{PerMinute: 60, Burst: 10},
		globalRead: Limits{PerMinute: 2400, Burst: 400}, globalWrite: Limits{PerMinute: 600, Burst: 100},
		systemRead: Limits{PerMinute: 4800, Burst: 800}, systemWrite: Limits{PerMinute: 1200, Burst: 200},
	},
	PresetHigh: {
		read: Limits{PerMinute: 1200, Burst: 200}, write: Limits{PerMinute: 300, Burst: 50},
		globalRead: Limits{PerMinute: 12000, Burst: 2000}, globalWrite: Limits{PerMinute: 3000, Burst: 500},
		systemRead: Limits{PerMinute: 24000, Burst: 4000}, systemWrite: Limits{PerMinute: 6000, Burst: 1000},
	},
}

// Limiter implements mcp.RateLimiter.
type Limiter struct {
	mu          sync.Mutex
	buckets     map[string]*bucket
	read        Limits
	write       Limits
	globalRead  Limits
	globalWrite Limits
	systemRead  Limits
	systemWrite Limits
	maxBuckets  int
	now         func() time.Time
}

var _ mcp.RateLimiter = (*Limiter)(nil)

// New validates the configuration and builds a limiter.
func New(config Config) (*Limiter, error) {
	preset := config.Preset
	if preset == "" {
		preset = PresetMedium
	}
	if !preset.IsKnown() {
		return nil, fmt.Errorf("ratelimit: undeclared preset %q", preset)
	}
	bundle, ok := presets[preset]
	if !ok {
		// Custom has no baseline; every field must be supplied.
		bundle = presetBundle{}
	}
	resolved := bundle
	if config.Read.PerMinute != 0 || config.Read.Burst != 0 {
		resolved.read = config.Read
	}
	if config.Write.PerMinute != 0 || config.Write.Burst != 0 {
		resolved.write = config.Write
	}
	if config.GlobalRead.PerMinute != 0 || config.GlobalRead.Burst != 0 {
		resolved.globalRead = config.GlobalRead
	}
	if config.GlobalWrite.PerMinute != 0 || config.GlobalWrite.Burst != 0 {
		resolved.globalWrite = config.GlobalWrite
	}
	if config.SystemRead.PerMinute != 0 || config.SystemRead.Burst != 0 {
		resolved.systemRead = config.SystemRead
	}
	if config.SystemWrite.PerMinute != 0 || config.SystemWrite.Burst != 0 {
		resolved.systemWrite = config.SystemWrite
	}
	for name, limits := range map[string]Limits{
		"read": resolved.read, "write": resolved.write,
		"global read": resolved.globalRead, "global write": resolved.globalWrite,
		"system read": resolved.systemRead, "system write": resolved.systemWrite,
	} {
		if limits.PerMinute <= 0 || limits.Burst <= 0 {
			return nil, fmt.Errorf("ratelimit: %s limits must have positive rate and burst", name)
		}
	}
	maxBuckets := config.MaxBuckets
	if maxBuckets == 0 {
		maxBuckets = 4096
	}
	if maxBuckets < 16 {
		return nil, errors.New("ratelimit: MaxBuckets must be at least 16")
	}
	now := config.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Limiter{
		buckets:     make(map[string]*bucket, maxBuckets),
		read:        resolved.read,
		write:       resolved.write,
		globalRead:  resolved.globalRead,
		globalWrite: resolved.globalWrite,
		systemRead:  resolved.systemRead,
		systemWrite: resolved.systemWrite,
		maxBuckets:  maxBuckets,
		now:         now,
	}, nil
}

// Snapshot reports the bounded bucket map size. It is the observable form of the limiter's
// memory bound; a dashboard can alert when the map reaches its ceiling.
type Snapshot struct {
	Buckets    int
	MaxBuckets int
}

// Snapshot returns the current bucket observation.
func (l *Limiter) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Snapshot{Buckets: len(l.buckets), MaxBuckets: l.maxBuckets}
}

// Allow spends one request from every bucket that applies to the actor.
func (l *Limiter) Allow(_ context.Context, actor app.Actor, class mcp.RateClass) (mcp.LimitDecision, error) {
	limits, global, system, err := l.budgets(class)
	if err != nil {
		return mcp.LimitDecision{}, err
	}
	now := l.now()
	privileged := actor.Principal.Kind == contract.PrincipalKindUser &&
		(actor.Role == domain.RoleOwner || actor.Role == domain.RoleAdmin)

	l.mu.Lock()
	defer l.mu.Unlock()
	// Make room for the system, global and principal buckets this request may create, and
	// trim back to the hard ceiling afterwards. Without both bounds a request that recreates
	// all three could step over the ceiling before the next eviction.
	l.trim(now, l.maxBuckets-3)
	defer l.trim(now, l.maxBuckets)
	if decision := l.spend("system:"+string(class), system, now); !decision.Allowed {
		return decision, nil
	}
	if privileged {
		return mcp.LimitDecision{Allowed: true}, nil
	}
	if decision := l.spend("global:"+string(class), global, now); !decision.Allowed {
		return decision, nil
	}
	key := "principal:" + string(actor.Principal.Kind) + ":" + actor.Principal.ID + ":" + string(class)
	return l.spend(key, limits, now), nil
}

// budgets resolves the class-specific per-principal, global and system limits.
func (l *Limiter) budgets(class mcp.RateClass) (Limits, Limits, Limits, error) {
	switch class {
	case mcp.RateClassRead:
		return l.read, l.globalRead, l.systemRead, nil
	case mcp.RateClassWrite:
		return l.write, l.globalWrite, l.systemWrite, nil
	default:
		return Limits{}, Limits{}, Limits{}, fmt.Errorf("ratelimit: undeclared rate class %q", class)
	}
}

// spend consumes one token from a named bucket.
func (l *Limiter) spend(key string, limits Limits, now time.Time) mcp.LimitDecision {
	current, ok := l.buckets[key]
	if !ok {
		current = newBucket(limits, now)
		l.buckets[key] = current
	}
	current.lastSeen = now
	allowed, retry := current.take(now)
	return mcp.LimitDecision{Allowed: allowed, RetryAfterSeconds: retry}
}

// trim keeps the live bucket map at or below limit. Idle entries older than ten minutes are
// removed first, then the least-recently-used entries. An evicted bucket starts full again,
// which is a deliberate availability trade-off for a bounded-memory process and is documented
// in docs/MCP-CREDENTIALS.md.
func (l *Limiter) trim(now time.Time, limit int) {
	if limit < 1 {
		limit = 1
	}
	cutoff := now.Add(-10 * time.Minute)
	for key, candidate := range l.buckets {
		if candidate.lastSeen.Before(cutoff) {
			delete(l.buckets, key)
		}
	}
	for len(l.buckets) > limit {
		oldestKey := ""
		var oldest time.Time
		for key, candidate := range l.buckets {
			if oldestKey == "" || candidate.lastSeen.Before(oldest) {
				oldestKey = key
				oldest = candidate.lastSeen
			}
		}
		if oldestKey == "" {
			return
		}
		delete(l.buckets, oldestKey)
	}
}

// bucket is one token bucket.
type bucket struct {
	tokens    float64
	updated   time.Time
	lastSeen  time.Time
	perSecond float64
	burst     float64
}

// newBucket starts a bucket full so a burst is available immediately.
func newBucket(limits Limits, now time.Time) *bucket {
	burst := float64(limits.Burst)
	return &bucket{
		tokens:    burst,
		updated:   now,
		lastSeen:  now,
		perSecond: float64(limits.PerMinute) / 60,
		burst:     burst,
	}
}

// take refills the bucket and spends one token when possible.
func (b *bucket) take(now time.Time) (bool, int) {
	if now.After(b.updated) {
		elapsed := now.Sub(b.updated).Seconds()
		b.tokens = math.Min(b.burst, b.tokens+elapsed*b.perSecond)
		b.updated = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	missing := 1 - b.tokens
	retry := int(math.Ceil(missing / b.perSecond))
	if retry < 1 {
		retry = 1
	}
	return false, retry
}
