// Package sqlitestore implements the persistence contract on SQLite.
//
// It is the only package that knows the schema. Everything above it (application services, REST,
// MCP, CLI) talks to internal/persistence, and everything below it (pragma policy, pooling, busy
// retry, filesystem checks) lives in internal/storage. The driver import is confined to
// internal/storage/sqliteconn, so swapping a driver version is a one-line change in go.mod plus
// that package, not a schema-wide review.
//
// # Migration ownership
//
// Migrations are embedded from per-feature directories:
//
//	migrations/base/      0001_base_schema.sql                   (Issue #4)
//	migrations/profile/   0002_profile_preferences.sql           (Issue #4, contract from #3)
//	migrations/telemetry/ 0003_telemetry_ingestion.sql           (Issue #10)
//	migrations/telemetry/ 0004_platform_virtualization.sql       (Issue #10)
//	migrations/notifications/ 0005_notification_delivery.sql     (Issue #15)
//	migrations/policy/    0006_collection_policy_sync.sql        (Issue #11)
//	migrations/auth/      0007_auth.sql                          (Issue #8)
//	migrations/bootstrap/ 0008_bootstrap_enrollment.sql           (Issue #9)
//	migrations/identity/  0009_identity_key_lifecycle.sql         (Issue #30)
//	migrations/audit/     0010_audit_integrity.sql                (Issue #33)
//	migrations/rbac/      0011_rbac.sql                           (Issue #31)
//	migrations/discovery/ 0012_discovery_lifecycle.sql           (Issue #17)
//	migrations/discovery/ 0013_discovery_availability.sql        (Issue #17)
//	migrations/tasks/     0014_task_engine.sql                   (Issue #20)
//	migrations/tasks/     0015_plan_approval_workflow.sql         (Issue #25)
//	migrations/logs/      0016_log_sources.sql                   (Issue #19)
//	migrations/credentials/ 0017_mcp_credentials.sql             (Issue #37)
//	migrations/resourcegraph/ 0018_resource_graph.sql            (Issue #40)
//	migrations/drift/     0019_config_drift.sql                  (Issue #22)
//	migrations/adaptive/  0020_metric_aggregates.sql             (Issue #32)
//	migrations/packages/  0021_package_update_state.sql          (Issue #24)
//	migrations/maintenance/ 0022_notification_retention.sql        (Issue #28)
//	migrations/maintenance/ 0023_retention_indexes.sql             (Issue #28)
//	migrations/packages/  0024_package_upgrade_lock.sql           (Issue #26)
//	migrations/healthchecks/ 0025_healthchecks.sql                 (Issue #27)
//	migrations/watchtower/ 0026_watchtower_observation.sql         (Issue #23)
//	migrations/dryrun/    0027_dryrun_impact_provenance.sql        (Issue #42)
//	migrations/evidence/  0028_evidence_snapshot.sql              (Issue #44)
//	migrations/systemdadmin/ 0029_systemd_admin.sql               (Issue #54)
//	migrations/stepup/    0030_task_reconciliation.sql            (Issue #43)
//	migrations/redaction/ 0031_evidence_redaction.sql             (Issue #45)
//	migrations/compose/   0032_compose_config.sql                 (Issue #55)
//	migrations/disasterrecovery/ 0033_disaster_recovery.sql       (Issue #51)
//	migrations/exportjobs/ 0034_export_jobs.sql                   (Issue #47)
//	migrations/legalhold/ 0035_export_legal_hold.sql              (Issue #49)
//	migrations/adaptive/  0036_metric_aggregate_labels.sql      (Issue #84)
//	migrations/mcpclient/ 0037_mcp_client_configs.sql            (Issue #39)
//	migrations/mcpexport/ 0038_export_preauthorizations.sql       (Issue #48)
//	migrations/skills/    0039_skills.sql                       (Issue #38)
//	migrations/sessionmfa/ 0040_session_mfa_method.sql           (Issue #130)
//	migrations/oidcmfa/ 0041_oidc_challenge_identity.sql         (Issue #259)
//	migrations/grantrevisions/ 0042_grant_revisions.sql               (Issue #290)
//	migrations/tasks/     0043_task_step_confirmations.sql        (Issue #291)
//
// 0026, 0027, 0028 and 0029 are contiguous after 0025: #23 took 0026, #42 took 0027, #44 took
// 0028 and #54 takes 0029. #43 then took 0030, #45 renumbered to 0031 and #55 landed last and took
// 0032. Issue #51 appended 0033 after #43, #45 and #55 were merged, #47 appended 0034, #49
// appended 0035, #84 appended 0036, #39 appended 0037, #48 appended 0038 and #38 appended
// 0039. Issue #130 added 0040 and #259 added 0041. A build that skipped a number would fail to load,
// so the branch that lands last
// renumbers — the same rule the package lock followed at 0022 -> 0024. docs/PERSISTENCE.md
// records the rule and the history.
//
// A feature Issue that needs a table appends `NNNN_feature_snake_case.sql` in its own directory
// and adds that directory to the EmbedFS list below. It never edits an existing migration and
// never reuses a version number: the version is the numeric prefix and is global across
// directories. See docs/PERSISTENCE.md for the full convention.
package sqlitestore

import (
	"embed"
	"fmt"

	"github.com/sagehou/FleetOps/internal/persistence/migrate"
)

// migrationFS holds every migration this build ships.
//
//go:embed migrations/base/*.sql migrations/profile/*.sql migrations/telemetry/*.sql migrations/notifications/*.sql migrations/policy/*.sql migrations/auth/*.sql migrations/bootstrap/*.sql migrations/rbac/*.sql migrations/identity/*.sql migrations/audit/*.sql migrations/discovery/*.sql migrations/tasks/*.sql migrations/logs/*.sql migrations/credentials/*.sql migrations/resourcegraph/*.sql migrations/drift/*.sql migrations/adaptive/*.sql migrations/packages/*.sql migrations/maintenance/*.sql migrations/healthchecks/*.sql migrations/watchtower/*.sql migrations/dryrun/*.sql migrations/evidence/*.sql migrations/systemdadmin/*.sql migrations/stepup/*.sql migrations/redaction/*.sql migrations/compose/*.sql migrations/disasterrecovery/*.sql migrations/exportjobs/*.sql migrations/legalhold/*.sql migrations/mcpclient/*.sql migrations/mcpexport/*.sql migrations/skills/*.sql migrations/sessionmfa/*.sql migrations/oidcmfa/*.sql migrations/grantrevisions/*.sql
var migrationFS embed.FS

// migrationRoots lists the directories to merge, in the order they are documented. The loader
// merges by version number, so the order here only affects error messages and the upgrade of a
// brand-new database; correctness comes from the merged, contiguous version sequence.
var migrationRoots = []string{
	"migrations/base",
	"migrations/profile",
	"migrations/telemetry",
	"migrations/notifications",
	"migrations/policy",
	"migrations/auth",
	"migrations/bootstrap",
	"migrations/identity",
	"migrations/audit",
	"migrations/rbac",
	"migrations/discovery",
	"migrations/tasks",
	"migrations/logs",
	"migrations/credentials",
	"migrations/resourcegraph",
	"migrations/drift",
	"migrations/adaptive",
	"migrations/packages",
	"migrations/maintenance",
	"migrations/healthchecks",
	"migrations/watchtower",
	"migrations/dryrun",
	"migrations/evidence",
	"migrations/systemdadmin",
	"migrations/stepup",
	"migrations/redaction",
	"migrations/compose",
	"migrations/disasterrecovery",
	"migrations/exportjobs",
	"migrations/legalhold",
	"migrations/mcpclient",
	"migrations/mcpexport",
	"migrations/skills",
	"migrations/sessionmfa",
	"migrations/oidcmfa",
	"migrations/grantrevisions",
}

// Migrations returns the embedded migration set for the Control Plane database.
//
// A feature package contributes its own directory by adding it to migrationRoots; the merge fails
// loudly on a duplicate or a gap, so a half-shipped history cannot reach production.
func Migrations() (*migrate.Set, error) {
	set, err := migrate.LoadAll(migrationFS, migrationRoots...)
	if err != nil {
		return nil, fmt.Errorf("load embedded migrations: %w", err)
	}
	return set, nil
}
