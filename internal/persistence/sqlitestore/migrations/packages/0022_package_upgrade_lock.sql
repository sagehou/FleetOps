-- 0022_package_upgrade_lock.sql
--
-- Issue #26 applies an approved package plan to one node. Two executions of the same plan are
-- already impossible (one plan binds one task, and the Agent's attempt ledger refuses a replayed
-- attempt), but two different approved plans for the same node could otherwise run at once. The
-- package manager is a node-wide singleton: overlapping `apt-get`/`dnf` invocations either fight
-- for the same lock or interleave a dependency transaction.
--
-- This additive migration makes "one live package upgrade per node" a storage fact:
--
--   * `package_upgrade_locks` is keyed by `node_id`. Submission inserts the row in the same
--     transaction as the task; a second insert fails with a primary-key conflict, so the losing
--     submission rolls back with no task and no audit row.
--   * The row is released by the terminal-state trigger below. `unknown` is deliberately not
--     terminal: an uncertain upgrade may have applied packages and must be reconciled before
--     another upgrade is allowed on that node.
--   * `ON DELETE CASCADE` from `tasks` and `nodes` keeps the lock from outliving the row it
--     describes; the explicit delete trigger covers a task row removed by retention.
--
-- No existing table is altered and no row changes meaning. The package state and event
-- projection added by 0021 remain untouched.

CREATE TABLE package_upgrade_locks (
	node_id     TEXT NOT NULL PRIMARY KEY
		REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	plan_id     TEXT NOT NULL UNIQUE
		REFERENCES plans (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	task_id     TEXT NOT NULL UNIQUE
		REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	acquired_at TEXT NOT NULL,
	CHECK (length(node_id) = 36 AND node_id = lower(node_id)),
	CHECK (length(plan_id) = 36 AND plan_id = lower(plan_id)),
	CHECK (length(task_id) = 36 AND task_id = lower(task_id)),
	CHECK (length(acquired_at) >= 20 AND substr(acquired_at, -1) = 'Z')
) STRICT;

-- Free the node when its upgrade reaches a terminal task state. The list is the frozen
-- TaskLifecycleTerminal set; `unknown` is intentionally absent so reconciliation owns the node.
CREATE TRIGGER package_upgrade_locks_release_on_terminal
AFTER UPDATE OF status ON tasks
WHEN NEW.status IN ('succeeded', 'failed', 'cancelled', 'expired', 'partially_succeeded')
BEGIN
	DELETE FROM package_upgrade_locks WHERE task_id = NEW.id;
END;

-- A task can also disappear through a delete (cascade/retention); the same rule applies.
CREATE TRIGGER package_upgrade_locks_release_on_delete
AFTER DELETE ON tasks
BEGIN
	DELETE FROM package_upgrade_locks WHERE task_id = OLD.id;
END;
