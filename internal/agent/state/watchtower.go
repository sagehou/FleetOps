package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	agentwatchtower "github.com/sagehou/FleetOps/internal/agent/watchtower"
)

// WatchtowerStore is the Agent's durable Watchtower observation state.
//
// It implements the state port the telemetry manager reads and replaces. The table stores
// opaque JSON objects owned by internal/agent/watchtower; the store validates the scope/key
// identity but never interprets an instance, container or alert value. That keeps the image
// digest history and the alert deduplication on the node, while the Control Plane only receives
// the events the Agent decided to publish.
type WatchtowerStore struct {
	db *DB
}

// NewWatchtowerStore binds the store to an open Agent database.
func NewWatchtowerStore(db *DB) (*WatchtowerStore, error) {
	if db == nil {
		return nil, errors.New("state: database is required")
	}
	return &WatchtowerStore{db: db}, nil
}

// Load returns the state written by the previous observation.
//
// A corrupt row is an error rather than an empty state: silently losing the before digest or
// the active alert would make the next observation announce a duplicate or a false recovery.
func (s *WatchtowerStore) Load(ctx context.Context) (agentwatchtower.PriorState, error) {
	prior := agentwatchtower.PriorState{
		Instances:  make(map[string]agentwatchtower.InstanceState),
		Containers: make(map[string]agentwatchtower.ContainerImage),
		Alerts:     make(map[string]agentwatchtower.AlertState),
	}
	rows, err := s.db.SQL().QueryContext(ctx,
		`SELECT scope, key, value_json FROM agent_watchtower_state`)
	if err != nil {
		return prior, fmt.Errorf("read watchtower state: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			scope string
			key   string
			value string
		)
		if err := rows.Scan(&scope, &key, &value); err != nil {
			return prior, fmt.Errorf("scan watchtower state: %w", err)
		}
		switch scope {
		case "meta":
			var meta struct {
				Key string `json:"key"`
			}
			if err := json.Unmarshal([]byte(value), &meta); err != nil {
				return prior, fmt.Errorf("decode watchtower meta %q: %w", key, err)
			}
			if key == "last_observation" {
				prior.LastObservationKey = meta.Key
			}
		case "instance":
			var instance agentwatchtower.InstanceState
			if err := json.Unmarshal([]byte(value), &instance); err != nil {
				return prior, fmt.Errorf("decode watchtower instance %q: %w", key, err)
			}
			if instance.ContainerID != key {
				return prior, fmt.Errorf("watchtower instance %q does not match its stored identity", key)
			}
			prior.Instances[key] = instance
		case "container":
			var container agentwatchtower.ContainerImage
			if err := json.Unmarshal([]byte(value), &container); err != nil {
				return prior, fmt.Errorf("decode watchtower container %q: %w", key, err)
			}
			if container.Key != key {
				return prior, fmt.Errorf("watchtower container %q does not match its stored identity", key)
			}
			prior.Containers[key] = container
		case "alert":
			var alert agentwatchtower.AlertState
			if err := json.Unmarshal([]byte(value), &alert); err != nil {
				return prior, fmt.Errorf("decode watchtower alert %q: %w", key, err)
			}
			if alert.Key != key {
				return prior, fmt.Errorf("watchtower alert %q does not match its stored identity", key)
			}
			prior.Alerts[key] = alert
		default:
			// A scope this build does not know is a state written by a newer Agent. Refusing to
			// open it is safer than dropping data the next observation would need.
			return prior, fmt.Errorf("unknown watchtower state scope %q", scope)
		}
	}
	if err := rows.Err(); err != nil {
		return prior, fmt.Errorf("iterate watchtower state: %w", err)
	}
	return prior, nil
}

// Save replaces the complete state in one transaction.
//
// Replacement rather than a merge is deliberate: a container that disappeared must not keep
// its old digest forever, and an alert that was cleared must not reappear after a restart. The
// caller only calls Save after every event it produced was queued, so a process that dies
// before Save re-publishes deterministic event ids that the Control Plane deduplicates.
func (s *WatchtowerStore) Save(ctx context.Context, prior agentwatchtower.PriorState) error {
	tx, err := s.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin watchtower state transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_watchtower_state`); err != nil {
		return fmt.Errorf("clear watchtower state: %w", err)
	}
	if prior.LastObservationKey != "" {
		value, err := json.Marshal(map[string]string{"key": prior.LastObservationKey})
		if err != nil {
			return fmt.Errorf("encode watchtower meta: %w", err)
		}
		if err := insertWatchtowerState(ctx, tx, "meta", "last_observation", value); err != nil {
			return err
		}
	}
	for key, instance := range prior.Instances {
		if key == "" || instance.ContainerID != key {
			return fmt.Errorf("watchtower instance %q has an inconsistent identity", key)
		}
		value, err := json.Marshal(instance)
		if err != nil {
			return fmt.Errorf("encode watchtower instance %q: %w", key, err)
		}
		if err := insertWatchtowerState(ctx, tx, "instance", key, value); err != nil {
			return err
		}
	}
	for key, container := range prior.Containers {
		if key == "" || container.Key != key {
			return fmt.Errorf("watchtower container %q has an inconsistent identity", key)
		}
		value, err := json.Marshal(container)
		if err != nil {
			return fmt.Errorf("encode watchtower container %q: %w", key, err)
		}
		if err := insertWatchtowerState(ctx, tx, "container", key, value); err != nil {
			return err
		}
	}
	for key, alert := range prior.Alerts {
		if key == "" || alert.Key != key {
			return fmt.Errorf("watchtower alert %q has an inconsistent identity", key)
		}
		value, err := json.Marshal(alert)
		if err != nil {
			return fmt.Errorf("encode watchtower alert %q: %w", key, err)
		}
		if err := insertWatchtowerState(ctx, tx, "alert", key, value); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit watchtower state: %w", err)
	}
	return nil
}

func insertWatchtowerState(ctx context.Context, tx *sql.Tx, scope, key string, value []byte) error {
	if _, err := tx.ExecContext(ctx, `
INSERT INTO agent_watchtower_state (scope, key, value_json, updated_at)
VALUES (?, ?, ?, ?)`,
		scope, key, string(value), FormatTime(time.Now())); err != nil {
		return fmt.Errorf("write watchtower state %s/%s: %w", scope, key, err)
	}
	return nil
}
