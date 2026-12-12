package auth

import (
	"sync"
	"time"
)

// LimitPolicy describes progressive backoff after repeated failures.
//
// The first Free failures are not blocked: a person mistyping a password should not be punished. After
// that, each failure doubles the block until MaxBlock. A success clears the account's counter, so
// the penalty never follows correct use.
type LimitPolicy struct {
	Free         int
	InitialBlock time.Duration
	MaxBlock     time.Duration
	Window       time.Duration
	MaxEntries   int
}

// DefaultLimitPolicy is the documented baseline for account and address keys.
func DefaultLimitPolicy() LimitPolicy {
	return LimitPolicy{
		Free:         5,
		InitialBlock: 30 * time.Second,
		MaxBlock:     15 * time.Minute,
		Window:       time.Hour,
		MaxEntries:   10000,
	}
}

// Limiter is a bounded in-memory progressive-backoff counter.
//
// It is deliberately process-local: the Control Plane is a single instance, so a shared store would
// add a write amplification on every failed login without adding correctness. A restart forgets the
// backoff, which is an availability trade-off documented in docs/AUTH.md.
type Limiter struct {
	mu      sync.Mutex
	policy  LimitPolicy
	now     func() time.Time
	entries map[string]*limitEntry
}

type limitEntry struct {
	failures     int
	blockedUntil time.Time
	lastSeen     time.Time
}

// NewLimiter builds a limiter. A nil clock means time.Now.
func NewLimiter(policy LimitPolicy, now func() time.Time) *Limiter {
	if policy.Free < 0 {
		policy.Free = 0
	}
	if policy.InitialBlock <= 0 {
		policy.InitialBlock = 30 * time.Second
	}
	if policy.MaxBlock < policy.InitialBlock {
		policy.MaxBlock = policy.InitialBlock
	}
	if policy.Window <= 0 {
		policy.Window = time.Hour
	}
	if policy.MaxEntries <= 0 {
		policy.MaxEntries = 10000
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{policy: policy, now: now, entries: make(map[string]*limitEntry)}
}

// Allow reports whether the key may attempt now, plus how long to wait when it may not.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[key]
	if !ok {
		return true, 0
	}
	now := l.now()
	if entry.blockedUntil.After(now) {
		return false, entry.blockedUntil.Sub(now)
	}
	return true, 0
}

// Fail records one failure and applies the next backoff step.
func (l *Limiter) Fail(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry, ok := l.entries[key]
	if !ok {
		entry = &limitEntry{}
		l.entries[key] = entry
	}
	entry.failures++
	entry.lastSeen = now
	var block time.Duration
	if entry.failures > l.policy.Free {
		exponent := entry.failures - l.policy.Free - 1
		if exponent > 20 {
			exponent = 20
		}
		block = l.policy.InitialBlock << exponent
		if block > l.policy.MaxBlock || block <= 0 {
			block = l.policy.MaxBlock
		}
		entry.blockedUntil = now.Add(block)
	}
	l.pruneLocked(now)
	return block
}

// Succeed clears the counter for a key.
func (l *Limiter) Succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// pruneLocked bounds memory. It is called only from Fail, so a read-only flood cannot make the map
// grow without a failed authentication attempt behind it.
func (l *Limiter) pruneLocked(now time.Time) {
	if len(l.entries) <= l.policy.MaxEntries {
		return
	}
	cutoff := now.Add(-l.policy.Window)
	for key, entry := range l.entries {
		if entry.lastSeen.Before(cutoff) && !entry.blockedUntil.After(now) {
			delete(l.entries, key)
		}
	}
	for len(l.entries) > l.policy.MaxEntries {
		var oldestKey string
		var oldest time.Time
		for key, entry := range l.entries {
			if oldestKey == "" || entry.lastSeen.Before(oldest) {
				oldestKey, oldest = key, entry.lastSeen
			}
		}
		if oldestKey == "" {
			return
		}
		delete(l.entries, oldestKey)
	}
}
