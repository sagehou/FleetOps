/**
 * Client-generated idempotency keys for retry-safe mutations.
 *
 * The key identifies one user intent, not one HTTP attempt: a failed request keeps its key so
 * a retry can be replayed safely by the server, while a successful create generates a new key
 * for the next object. `crypto.randomUUID` is the normal source; the fallback keeps the console
 * usable in an embedded browser that does not expose it over plain HTTP.
 */

/** Returns a new opaque idempotency key. */
export function newIdempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID()
  }

  const random = Math.random().toString(36).slice(2)
  return `idem-${Date.now().toString(36)}-${random}`
}
