# Legal Hold (Issue #49)

Legal Hold protects one existing Export ID. It does not create a second package, does not change
who may read or download the export, and does not extend retention of the logs or metrics the
package was built from. The implementation lives in
`internal/controlplane/evidence/export/legalhold.go`; the cleanup pass consumes it through the
`LegalHoldGuard` port from Issue #47.

## State

The hold is stored on the export row, so the Export ID, manifest and audit references never move:

| Field | Meaning |
|---|---|
| `hold_active` | The cleanup guard. `0` means automatic removal may proceed. |
| `hold_held_at` / `hold_held_by_*` | When and by which human principal the hold was placed. |
| `hold_reason` | The reason supplied at placement. |
| `hold_next_review_at` | Due instant of the current 90-day review cycle. |
| `hold_last_review_reminded_at` | When the current cycle's reminder was accepted by the notifier. |

A hold may be placed while the package is `ready`, or after it became `expired` but before the ZIP
was removed. The latter keeps the lifecycle state `expired`: it protects the remaining bytes and
metadata without pretending the export became active again. A hold on a logically deleted export,
or on an export whose artifact was already removed, is refused.

## Authorization

- Owner and Admin only, and the account must hold `evidence.export`.
- An Agent principal is never allowed.
- The reason is required and bounded to 1024 bytes.
- Owner may place or release any hold. Admin must cover the export's frozen snapshot scope, or the
  export scope when the row predates the snapshot binding.
- Release always requires fresh MFA in the same five-minute step-up window the approval decision
  uses. A review that releases the hold is a release and needs the same step-up.
- A refusal is a 403 with `authz.denied`; the refusal reason is one of `not_export_administrator`,
  `scope_not_granted` or `step_up_required`.

A repeated placement returns the existing hold with no second audit event and no reset of the
review clock. A release of a package that is not held is likewise a no-op success.

## Bulk hold

`ApplyLegalHoldBatch` and `ReleaseLegalHoldBatch` accept a list of Export IDs and one reason. Every
item is authorized and persisted independently, so a missing or out-of-scope ID is reported on that
item and does not roll back the others. Duplicate IDs in one request are processed once. A bulk
release performs one MFA check for the request and then applies the per-item scope rule.

Per-item outcomes are `applied`, `already_held`, `released`, `not_held` and `refused`. A refused
item carries the stable problem code; a partial result is never reported as a total failure.

## 90-day review

The default cadence is 90 days (`--export-hold-review-interval`, 24h–3650d). A maintenance sweep
lists active holds whose `hold_next_review_at` is due and that have not been reminded for the
current cycle, sends one reminder through the Issue #15 notification pipeline, and only then writes
`hold_last_review_reminded_at`. A notification outage therefore retries on the next pass instead of
losing the reminder. Reminders are advisory: they never release a hold and never alter cleanup.

A recorded review decision is one of:

- `continue` — the hold stays active and the next review is scheduled from the decision instant.
  Fresh MFA is not required because the decision grants no new access.
- `release` — the package follows the release rules below.

Both decisions append an audit event. A due review that was never performed does not release or
weaken the hold, and it does not permit automatic cleanup.

## Release and cleanup

Release clears the guard; it never deletes bytes directly.

- Package lifetime already elapsed, or the hold was placed on an already-expired package: the
  cleanup queue is rescheduled immediately. The next cleanup pass re-reads the guard and then removes
  the ZIP through the ordinary Issue #47 path.
- Package lifetime still running: the export stays `held` with no active hold. The normal expiry
  sweep moves it to `expired` at `expires_at` and schedules cleanup after the download grace.

The artifact deletion itself runs inside one write transaction that re-checks the guard. A hold and
a deletion therefore serialize: the hold either commits first (the cleanup is deferred, the queue
row stays pending and no attempt is consumed) or the deletion commits first (the hold attempt sees
`artifact_deleted_at` and is refused). There is no state where an active hold and a removed artifact
coexist. A guard lookup error fails closed: the cleanup pass reports the error and the queue row is
not completed.

## Audit

Every operation appends to the Issue #33 chain with the actor, the Export ID, the reason, the result,
the review instant and the step-up method where applicable:

| Action | Meaning |
|---|---|
| `evidence.legal_hold_applied` | A hold was placed. |
| `evidence.legal_hold_released` | A hold was released, directly or by a review. |
| `evidence.legal_hold_reviewed` | A review was continued. |
| `evidence.legal_hold_review_reminded` | The current cycle's reminder was accepted. |
| `evidence.legal_hold_cleanup_blocked` | Reserved for a cleanup refusal that needs an explicit record. |

Denials use the existing `authz.denied` event. The audit detail never contains package content,
source log lines or a credential.

## Configuration

| Flag | Default | Bound |
|---|---|---|
| `--export-hold-review-interval` | `2160h` (90 days) | 24h–3650d |

The hold itself is indefinite. The interval only controls when the next review reminder is due.

## What this Issue does not own

- The export lifecycle, queue, TTL and cleanup queue remain Issue #47's.
- The notification transport remains Issue #15's. The event pipeline is node-scoped, so a reminder
  for an instance-scoped Export ID reuses the #15 catalogs, locale and sender rather than inventing
  a fake node episode.
- The OpenAPI surface is #3's. The business half is implemented and tested; no unpublished route is
  mounted here.
- Underlying log and metric retention is unchanged. A hold on a package does not hold the source.