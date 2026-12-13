package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Resource freshness and the bounded read cache added by Issue #35.
//
// The 2026-07-28 profile is stateless at the protocol layer: no session, no per-caller
// conversation. A short-lived read cache is application state, not protocol state. It is
// keyed by the stable resource URI *and* the caller's effective grants, so a permission or
// scope reduction misses the cache on the next request; every use also re-runs the catalogue
// authorization that preceded the cached read.
//
// The three modes are the contract vocabulary from SubscriptionTarget:
//
//   - cache (default): serve a fresh entry, otherwise read live and store.
//   - prefer_live: bypass a fresh entry; if the live read times out, serve a stale entry.
//   - require_live: bypass every completed entry and join only an in-flight identical read.
//     A timeout is an explicit failure, never a stale answer.
//
// Concurrent identical reads are coalesced. The cache key includes the grants fingerprint, so
// two callers with different scopes never share an entry: coalescing cannot widen visibility.

// freshnessMode is the declared resource freshness request.
type freshnessMode string

const (
	freshnessCache       freshnessMode = "cache"
	freshnessPreferLive  freshnessMode = "prefer_live"
	freshnessRequireLive freshnessMode = "require_live"
)

// freshnessMetadataKey is the per-request `_meta` key. It is an identifier, never localized.
const freshnessMetadataKey = "fleetops/freshness"

// parseFreshness reads the declared freshness mode. An empty value means the default.
func parseFreshness(raw string) (freshnessMode, error) {
	switch freshnessMode(strings.TrimSpace(raw)) {
	case "", freshnessCache:
		return freshnessCache, nil
	case freshnessPreferLive:
		return freshnessPreferLive, nil
	case freshnessRequireLive:
		return freshnessRequireLive, nil
	default:
		return "", fmt.Errorf("freshness must be one of %q, %q or %q", freshnessCache, freshnessPreferLive, freshnessRequireLive)
	}
}

// resourceClass selects the documented cache window and read timeout.
//
// The classification is by data shape, not by caller: a status read is cheap and changes
// quickly, a host inventory read is heavier, and a graph or drift query is a bounded scan.
type resourceClass int

const (
	resourceClassStatus resourceClass = iota
	resourceClassAsset
	resourceClassComplex
)

// Documented cache windows and timeouts. They are constants rather than configuration because
// the Issue fixes the defaults; a deployment changes behaviour by asking for a freshness mode,
// not by silently redefining what "cache" means.
const (
	statusCacheTTL  = 5 * time.Second
	assetCacheTTL   = 10 * time.Second
	complexCacheTTL = 30 * time.Second

	statusReadTimeout  = 5 * time.Second
	assetReadTimeout   = 10 * time.Second
	complexReadTimeout = 30 * time.Second

	// maxResourceCacheEntries bounds memory. A grant change permanently retires an old
	// fingerprint entry, so the cache evicts the oldest entry instead of growing with every
	// authorization edit.
	maxResourceCacheEntries = 512
)

// ttl returns the cache window for the class.
func (c resourceClass) ttl() time.Duration {
	switch c {
	case resourceClassStatus:
		return statusCacheTTL
	case resourceClassAsset:
		return assetCacheTTL
	default:
		return complexCacheTTL
	}
}

// timeout returns the live-read deadline for the class.
func (c resourceClass) timeout() time.Duration {
	switch c {
	case resourceClassStatus:
		return statusReadTimeout
	case resourceClassAsset:
		return assetReadTimeout
	default:
		return complexReadTimeout
	}
}

// cacheEntry is one completed resource body and the instant it was read.
type cacheEntry struct {
	body     []byte
	storedAt time.Time
	ttl      time.Duration
}

// inflightRead lets every identical concurrent request wait for one live read.
type inflightRead struct {
	done    chan struct{}
	body    []byte
	failure *protocolFailure
}

// resourceCache is the bounded application-level read cache.
//
// It never stores a credential, a request body or an authorization decision: the body is the
// resource document that was already authorized and filtered for the grants in its key.
type resourceCache struct {
	mu       sync.Mutex
	now      func() time.Time
	entries  map[string]cacheEntry
	inflight map[string]*inflightRead
}

// newResourceCache returns an empty cache bound to the server clock.
func newResourceCache(now func() time.Time) *resourceCache {
	return &resourceCache{
		now:      now,
		entries:  map[string]cacheEntry{},
		inflight: map[string]*inflightRead{},
	}
}

// grantsFingerprint hashes the effective authorization inputs that shape a resource body.
//
// Principal identity, permissions and scopes all participate. Two requests by the same caller
// after a grant reduction therefore use different keys, which is what keeps security invariant
// 8 (a permission reduction is visible on the next request) true even with a warm cache.
func grantsFingerprint(actor app.Actor) string {
	permissions := make([]string, 0, len(actor.Permissions))
	for _, permission := range actor.Permissions {
		permissions = append(permissions, string(permission))
	}
	sort.Strings(permissions)
	scopes := make([]string, 0, len(actor.Scopes))
	for _, scope := range actor.Scopes {
		scopes = append(scopes, string(scope.Type)+":"+scope.ID)
	}
	sort.Strings(scopes)
	capabilities := make([]string, 0, len(actor.Capabilities))
	for _, capability := range actor.Capabilities {
		capabilities = append(capabilities, string(capability))
	}
	sort.Strings(capabilities)
	owner := ""
	if actor.OwningUserID != nil {
		owner = string(*actor.OwningUserID)
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		string(actor.Principal.Kind),
		actor.Principal.ID,
		string(actor.Role),
		strings.Join(permissions, ","),
		strings.Join(scopes, ","),
		strings.Join(capabilities, ","),
		owner,
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// cacheKey is the stable URI plus the caller's grants fingerprint.
func cacheKey(uri, fingerprint string) string {
	return uri + "\x00" + fingerprint
}

// invalidate drops every entry for one canonical URI, across every grants fingerprint.
//
// It is called by a write path after the mutation commits and by the resource feed when a
// subscription observes a change. Expiring the entry before the write would let a concurrent
// read repopulate the cache with the pre-write value, so the call sites invalidate after.
func (c *resourceCache) invalidate(uri string) {
	prefix := uri + "\x00"
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.entries {
		if strings.HasPrefix(key, prefix) {
			delete(c.entries, key)
		}
	}
}

// read returns a resource body, subject to the freshness mode and class bounds.
//
// The caller has already authorized the resource. read runs with the class deadline and is
// coalesced with an identical in-flight read. A failure is a protocol failure so the same
// stable Problem document reaches the client for a timeout, an oversized body and an
// unavailable dependency.
func (c *resourceCache) read(ctx context.Context, key string, mode freshnessMode,
	class resourceClass, read func(context.Context) ([]byte, *protocolFailure)) ([]byte, *protocolFailure) {
	readCtx, cancel := context.WithTimeout(ctx, class.timeout())
	defer cancel()

	c.mu.Lock()
	entry, hasEntry := c.entries[key]
	fresh := hasEntry && c.now().Sub(entry.storedAt) < entry.ttl
	if mode != freshnessRequireLive && fresh {
		c.mu.Unlock()
		return entry.body, nil
	}
	// A stale entry is the documented prefer-live fallback. It is deliberately kept even
	// when it has expired: the alternative to stale data here is an error, not fresher data.
	staleBody, hasStale := entry.body, hasEntry
	if call, inFlight := c.inflight[key]; inFlight {
		c.mu.Unlock()
		select {
		case <-call.done:
			if call.failure == nil {
				return call.body, nil
			}
			if mode == freshnessPreferLive && hasStale {
				return staleBody, nil
			}
			return nil, call.failure
		case <-readCtx.Done():
			if mode == freshnessPreferLive && hasStale {
				return staleBody, nil
			}
			return nil, readTimeoutFailure(class)
		}
	}
	call := &inflightRead{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	body, failure := read(readCtx)
	if failure != nil && readCtx.Err() != nil {
		// The handler may map a canceled context to a generic read failure. The class
		// deadline is the documented cause here, so the client receives the stable
		// retryable timeout rather than an indistinguishable "not available".
		failure = readTimeoutFailure(class)
	}

	c.mu.Lock()
	if failure == nil {
		c.storeLocked(key, cacheEntry{body: body, storedAt: c.now(), ttl: class.ttl()})
	}
	delete(c.inflight, key)
	call.body, call.failure = body, failure
	close(call.done)
	c.mu.Unlock()

	if failure != nil {
		if mode == freshnessPreferLive && hasStale {
			return staleBody, nil
		}
		return nil, failure
	}
	return body, nil
}

// storeLocked inserts one entry and evicts the oldest when the bound is reached.
func (c *resourceCache) storeLocked(key string, entry cacheEntry) {
	if len(c.entries) >= maxResourceCacheEntries {
		oldestKey := ""
		var oldest time.Time
		for candidate, value := range c.entries {
			if oldestKey == "" || value.storedAt.Before(oldest) {
				oldestKey, oldest = candidate, value.storedAt
			}
		}
		if oldestKey != "" {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = entry
}

// readTimeoutFailure is the explicit require-live (or cache-mode) timeout.
//
// It is a dependency-unavailable result rather than an empty document: "the live query did not
// finish" is a different fact from "the resource is empty", and only the former is retryable.
func readTimeoutFailure(class resourceClass) *protocolFailure {
	detail := fmt.Sprintf("the live resource read did not finish within %s", class.timeout())
	problem := newProblem(contract.ErrorCodeDependencyUnavailable, 504, detail)
	problem.Retryable = ptr(true)
	problem.Recovery = ptr("retry_later")
	return &protocolFailure{
		status: 504,
		err: RPCError{
			Code:    codeInternalError,
			Message: "the live resource read timed out",
			Data:    problem,
		},
	}
}

// InvalidateResource drops cached bodies for one canonical resource URI.
//
// It is the write-path propagation seam: a tool that changes state calls it after the service
// commits. The method is exported so the Control Plane can also call it from the resource feed
// when a subscription observes an update; it never accepts a caller-supplied cache key.
func (s *Server) InvalidateResource(uri string) {
	if s.cache != nil {
		s.cache.invalidate(uri)
	}
}
