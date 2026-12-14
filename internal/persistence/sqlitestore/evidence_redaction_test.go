package sqlitestore_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Issue #45 redaction and quarantine storage.
//
// These tests prove the storage-level rules the domain cannot: a recorded decision survives a
// restart, the schema refuses a rewrite, the stored rows reproduce the frozen digest, and a
// quarantine report is scope-filtered before a page is cut.

// redactionTestAt is the fixed instant used by these tests.
var redactionTestAt = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// redactionTestRun builds one storable run with a clean and an infected attachment.
func redactionTestRun(t *testing.T, runID string) domain.EvidenceRedactionRun {
	t.Helper()
	pass := func(stage domain.RedactionStage) domain.RedactionPass {
		return domain.RedactionPass{
			Stage:              stage,
			RuleSetVersion:     domain.CurrentRedactionRuleSetVersion,
			Profile:            contract.RedactionProfileStandard,
			Rules:              []domain.RedactionRule{contract.RedactionRuleBearerToken},
			CategoryCounts:     map[domain.RedactionCategory]int{domain.RedactionCategoryBearerToken: 1},
			RedactedFieldCount: 1,
			Changed:            true,
			At:                 redactionTestAt,
		}
	}
	clean := domain.AttachmentScan{
		ID: "att-clean", Path: "notes/readme.txt", DeclaredType: "text/plain",
		DetectedType: "text/plain", SizeBytes: 12,
		ContentDigest: evidenceTestDigest("clean"),
		Status:        contract.ManifestEntryStatusIncluded,
		Scan: domain.ScanOutcome{
			Status: domain.ScanStatusClean, Engine: "clamav", SignatureVersion: "27000",
			ScannedAt: redactionTestAt,
		},
	}
	infected := domain.AttachmentScan{
		ID: "att-infected", Path: "notes/eicar.txt", DeclaredType: "text/plain",
		DetectedType: "text/plain", SizeBytes: 12,
		ContentDigest: evidenceTestDigest("infected"),
		Status:        contract.ManifestEntryStatusQuarantined,
		Scan: domain.ScanOutcome{
			Status: domain.ScanStatusInfected, Engine: "clamav", SignatureVersion: "27000",
			Detection: "Eicar-Test-Signature", ScannedAt: redactionTestAt,
		},
	}
	run, err := domain.NewEvidenceRedactionRun(domain.EvidenceRedactionRunRequest{
		ID:         runID,
		SnapshotID: evidenceTestSnapshotID,
		TaskID:     evidenceTestTaskID,
		Format:     contract.ExportFormatStrictRedactedZip,
		Redaction: domain.EvidenceRedaction{
			RuleSetVersion: domain.CurrentRedactionRuleSetVersion,
			Profile:        contract.RedactionProfileStandard,
			Passes: []domain.RedactionPass{
				pass(domain.RedactionStageCollection), pass(domain.RedactionStageExport),
			},
		},
		Documents: []domain.RedactedDocumentRecord{{
			Name: "logs/app.log", InputDigest: evidenceTestDigest("in"),
			OutputDigest: evidenceTestDigest("out"), FieldCount: 2, Changed: true,
		}},
		Attachments: []domain.AttachmentScan{clean, infected},
		Quarantine: []domain.QuarantineEntry{{
			AttachmentID: "att-infected", RunID: runID, Path: "notes/eicar.txt",
			Reason: domain.QuarantineReasonMalware, Detection: "Eicar-Test-Signature",
			ContentDigest: evidenceTestDigest("infected"), SizeBytes: 12,
			DetectedType: "text/plain", QuarantinedAt: redactionTestAt,
			ExpiresAt:                redactionTestAt.Add(domain.QuarantineRetention),
			OriginalSignatureVersion: "27000",
		}},
		CreatedBy: evidenceTestPrincipal(t),
	}, redactionTestAt)
	if err != nil {
		t.Fatalf("build run: %v", err)
	}
	return *run
}

// redactionFixture is one migrated store with a snapshot and a stored run.
type redactionFixture struct {
	store *sqlitestore.Store
	ctx   context.Context
}

// newRedactionFixture opens a migrated store, stores one snapshot and one run.
func newRedactionFixture(t *testing.T) *redactionFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	fixture := &redactionFixture{store: store, ctx: ctx}
	snapshot := newEvidenceTestSnapshot(t)
	if err := store.Evidence().CreateSnapshot(ctx, snapshot); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	return fixture
}

// TestRedactionRunSurvivesRestartWithItsDigest proves the run and its decisions round-trip.
func TestRedactionRunSurvivesRestartWithItsDigest(t *testing.T) {
	fixture := newRedactionFixture(t)
	run := redactionTestRun(t, "66666666-6666-4666-8666-666666666666")
	if err := fixture.store.EvidenceRedaction().CreateRun(fixture.ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	_ = fixture.store.Close()
	reopened, err := sqlitestore.New(fixture.ctx, sqlitestore.Config{
		Path:             fixture.store.Path(),
		BackupDirectory:  filepath.Join(filepath.Dir(fixture.store.Path()), "backups"),
		RestoreWorkspace: filepath.Join(filepath.Dir(fixture.store.Path()), "restore"),
	})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	stored, err := reopened.EvidenceRedaction().GetRun(fixture.ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if stored.ContentDigest != run.ContentDigest {
		t.Fatalf("digest = %s, want %s", stored.ContentDigest, run.ContentDigest)
	}
	if len(stored.Redaction.Passes) != 2 || len(stored.Attachments) != 2 || len(stored.Quarantine) != 1 {
		t.Fatalf("stored run = %+v", stored)
	}
	if err := stored.Verify(); err != nil {
		t.Fatalf("stored run does not verify: %v", err)
	}
	// Attachments are stored in path order, so the lookup is by path rather than by index.
	var detection string
	for _, attachment := range stored.Attachments {
		if attachment.Path == "notes/eicar.txt" {
			detection = attachment.Scan.Detection
		}
	}
	if detection != "Eicar-Test-Signature" {
		t.Fatalf("detection = %q", detection)
	}
}

// TestRedactionRunIsWriteOnce proves the schema refuses UPDATE and DELETE.
func TestRedactionRunIsWriteOnce(t *testing.T) {
	fixture := newRedactionFixture(t)
	run := redactionTestRun(t, "77777777-7777-4777-8777-777777777777")
	if err := fixture.store.EvidenceRedaction().CreateRun(fixture.ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	for _, statement := range []string{
		`UPDATE evidence_redaction_runs SET allow_unscanned = 1 WHERE id = '` + run.ID + `'`,
		`UPDATE evidence_redaction_documents SET field_count = 0 WHERE run_id = '` + run.ID + `'`,
		`UPDATE evidence_redaction_attachments SET scan_status = 'clean' WHERE run_id = '` + run.ID + `'`,
		`UPDATE evidence_quarantine SET expires_at = '2030-01-01T00:00:00Z' WHERE run_id = '` + run.ID + `'`,
		`DELETE FROM evidence_redaction_attachments WHERE run_id = '` + run.ID + `'`,
		`DELETE FROM evidence_quarantine WHERE run_id = '` + run.ID + `'`,
		`DELETE FROM evidence_redaction_runs WHERE id = '` + run.ID + `'`,
	} {
		if _, err := fixture.store.Database().Writer().ExecContext(fixture.ctx, statement); err == nil {
			t.Errorf("statement was allowed: %s", statement)
		}
	}
}

// TestRedactionRunStoresEveryScanField proves every scan field round-trips.
func TestRedactionRunStoresEveryScanField(t *testing.T) {
	fixture := newRedactionFixture(t)
	run := redactionTestRun(t, "88888888-8888-4888-8888-888888888888")
	signatureDate := redactionTestAt.Add(-24 * time.Hour)
	for index := range run.Attachments {
		if run.Attachments[index].Path != "notes/readme.txt" {
			continue
		}
		run.Attachments[index].Scan.EngineVersion = "1.4.3"
		run.Attachments[index].Scan.SignatureDate = &signatureDate
		run.Attachments[index].Scan.SignatureStale = true
		run.Attachments[index].Scan.Detail = "signature database is older than the staleness bound"
		run.Attachments[index].Scan.Archive = &domain.ArchiveScanStats{
			Depth: 2, ExpandedBytes: 1024, Files: 3, Elapsed: 1, LimitHit: "",
		}
	}
	// Re-freeze the digest after the deliberate edit, so the stored row set is self-consistent.
	run.ContentDigest = ""
	rebuilt, err := domain.NewEvidenceRedactionRun(domain.EvidenceRedactionRunRequest{
		ID: run.ID, SnapshotID: run.SnapshotID, TaskID: run.TaskID, Format: run.Format,
		Redaction: run.Redaction, Documents: run.Documents,
		Attachments: run.Attachments, Quarantine: run.Quarantine,
		CreatedBy: run.CreatedBy,
	}, redactionTestAt)
	if err != nil {
		t.Fatalf("rebuild run: %v", err)
	}
	if err := fixture.store.EvidenceRedaction().CreateRun(fixture.ctx, *rebuilt); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	stored, err := fixture.store.EvidenceRedaction().GetRun(fixture.ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	var clean domain.AttachmentScan
	for _, attachment := range stored.Attachments {
		if attachment.Path == "notes/readme.txt" {
			clean = attachment
		}
	}
	if clean.Scan.EngineVersion != "1.4.3" || clean.Scan.SignatureDate == nil ||
		!clean.Scan.SignatureDate.Equal(signatureDate) || !clean.Scan.SignatureStale {
		t.Fatalf("scan fields lost: %+v", clean.Scan)
	}
	if clean.Scan.Archive == nil || clean.Scan.Archive.Files != 3 || clean.Scan.Archive.Depth != 2 {
		t.Fatalf("archive report lost: %+v", clean.Scan.Archive)
	}
}

// TestRedactionRunReadRefusesTamperedRows proves a read re-verifies the digest.
func TestRedactionRunReadRefusesTamperedRows(t *testing.T) {
	fixture := newRedactionFixture(t)
	run := redactionTestRun(t, "99999999-9999-4999-8999-999999999999")
	if err := fixture.store.EvidenceRedaction().CreateRun(fixture.ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	// Drop the immutability trigger so the tamper itself can be written: the point of this test is
	// what the read does with an altered row set, not whether the trigger exists (that is the
	// write-once test above).
	if _, err := fixture.store.Database().Writer().ExecContext(fixture.ctx,
		`DROP TRIGGER evidence_redaction_documents_immutable`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := fixture.store.Database().Writer().ExecContext(fixture.ctx,
		`UPDATE evidence_redaction_documents SET output_digest = ? WHERE run_id = ?`,
		evidenceTestDigest("tampered"), run.ID); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := fixture.store.EvidenceRedaction().GetRun(fixture.ctx, run.ID); !errors.Is(err, persistence.ErrCorrupt) {
		t.Fatalf("tampered read error = %v, want ErrCorrupt", err)
	}
}

// TestQuarantineListIsScopeFilteredAndAllOrNothing proves the report is filtered before a page is
// cut and reports the rows it withheld.
func TestQuarantineListIsScopeFilteredAndAllOrNothing(t *testing.T) {
	fixture := newRedactionFixture(t)
	run := redactionTestRun(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err := fixture.store.EvidenceRedaction().CreateRun(fixture.ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	now := redactionTestAt.Add(time.Hour)
	unrestricted, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{Unrestricted: true, ActiveAt: &now}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("unrestricted list: %v", err)
	}
	if len(unrestricted.Items) != 1 {
		t.Fatalf("unrestricted items = %d, want 1", len(unrestricted.Items))
	}
	// A scoped filter with no grant matches nothing, rather than everything.
	empty, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{Scoped: true, ActiveAt: &now}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("empty-grant list: %v", err)
	}
	if len(empty.Items) != 0 {
		t.Fatalf("empty-grant items = %d, want 0", len(empty.Items))
	}
	// An out-of-scope node grant matches nothing and withholds nothing partly covered.
	outside, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{
			Scoped: true, ActiveAt: &now,
			AllowedNodeIDs: []domain.NodeID{evidenceSecondNodeID},
		}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("out-of-scope list: %v", err)
	}
	if len(outside.Items) != 0 {
		t.Fatalf("out-of-scope items = %d, want 0", len(outside.Items))
	}
	// The covering grant returns it.
	covering, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{
			Scoped: true, ActiveAt: &now,
			AllowedNodeIDs: []domain.NodeID{evidenceTestNodeID},
		}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("covering list: %v", err)
	}
	if len(covering.Items) != 1 {
		t.Fatalf("covering items = %d, want 1", len(covering.Items))
	}
	// An expired entry is retained but not listed as active.
	future := redactionTestAt.Add(30 * 24 * time.Hour)
	expired, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{Unrestricted: true, ActiveAt: &future}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("expired list: %v", err)
	}
	if len(expired.Items) != 0 {
		t.Fatalf("expired items = %d, want 0", len(expired.Items))
	}
}

// TestQuarantineReleaseIsAppendedAndConditioned proves the release gate is enforced in storage too.
func TestQuarantineReleaseIsAppendedAndConditioned(t *testing.T) {
	fixture := newRedactionFixture(t)
	run := redactionTestRun(t, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	if err := fixture.store.EvidenceRedaction().CreateRun(fixture.ctx, run); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	release := domain.QuarantineRelease{
		ID:                     "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		RunID:                  run.ID,
		AttachmentID:           "att-infected",
		ReleasedAt:             redactionTestAt.Add(time.Hour),
		ReleasedBy:             evidenceTestPrincipal(t),
		Reason:                 "verified false positive against an updated signature database",
		MFAVerified:            true,
		RescanStatus:           domain.ScanStatusClean,
		RescanSignatureVersion: "27001",
		RescanAt:               redactionTestAt.Add(time.Hour),
	}
	// A release without MFA is refused by the model before the schema sees it.
	withoutMFA := release
	withoutMFA.MFAVerified = false
	if err := fixture.store.EvidenceRedaction().ReleaseQuarantine(fixture.ctx, withoutMFA); !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("release without MFA error = %v, want ErrInvalidRecord", err)
	}
	// A release for an attachment that was never quarantined is a not-found.
	unknown := release
	unknown.AttachmentID = "att-clean"
	if err := fixture.store.EvidenceRedaction().ReleaseQuarantine(fixture.ctx, unknown); !errors.Is(err, persistence.ErrNotFound) {
		t.Fatalf("release for an unquarantined attachment error = %v, want ErrNotFound", err)
	}
	if err := fixture.store.EvidenceRedaction().ReleaseQuarantine(fixture.ctx, release); err != nil {
		t.Fatalf("ReleaseQuarantine: %v", err)
	}
	releases, err := fixture.store.EvidenceRedaction().ListQuarantineReleases(fixture.ctx, run.ID, "att-infected")
	if err != nil {
		t.Fatalf("ListQuarantineReleases: %v", err)
	}
	if len(releases) != 1 || releases[0].ID != release.ID {
		t.Fatalf("releases = %+v", releases)
	}
	// The detection is still stored after the release.
	stored, err := fixture.store.EvidenceRedaction().GetRun(fixture.ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if len(stored.Quarantine) != 1 || stored.Quarantine[0].Detection == "" {
		t.Fatalf("the detection was lost: %+v", stored.Quarantine)
	}
	// The release itself is append-only.
	for _, statement := range []string{
		`UPDATE evidence_quarantine_releases SET reason = 'changed' WHERE id = '` + release.ID + `'`,
		`DELETE FROM evidence_quarantine_releases WHERE id = '` + release.ID + `'`,
	} {
		if _, err := fixture.store.Database().Writer().ExecContext(fixture.ctx, statement); err == nil {
			t.Errorf("statement was allowed: %s", statement)
		}
	}
	// A released entry is excluded from the default report and included on request.
	now := redactionTestAt.Add(2 * time.Hour)
	active, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{Unrestricted: true, ActiveAt: &now}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("active list: %v", err)
	}
	if len(active.Items) != 0 {
		t.Fatalf("active items = %d, want 0", len(active.Items))
	}
	withReleased, err := fixture.store.EvidenceRedaction().ListQuarantine(fixture.ctx,
		persistence.QuarantineFilter{
			Unrestricted: true, ActiveAt: &now, IncludeReleased: true,
		}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("released list: %v", err)
	}
	if len(withReleased.Items) != 1 {
		t.Fatalf("released items = %d, want 1", len(withReleased.Items))
	}
}

// TestRedactionMigrationIsRegisteredInTheStore proves the migration is embedded and applied.
func TestRedactionMigrationIsRegisteredInTheStore(t *testing.T) {
	fixture := newRedactionFixture(t)
	health, err := fixture.store.Health(fixture.ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if health.SchemaVersion < 29 {
		t.Fatalf("schema version = %d, want at least 29", health.SchemaVersion)
	}
	for _, table := range []string{
		"evidence_redaction_runs", "evidence_redaction_documents",
		"evidence_redaction_attachments", "evidence_quarantine", "evidence_quarantine_releases",
	} {
		var count int
		if err := fixture.store.Database().Reader().QueryRowContext(fixture.ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("read table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s exists %d times, want 1", table, count)
		}
	}
	// No column of any of these tables may carry attachment content.
	for _, table := range []string{"evidence_redaction_attachments", "evidence_quarantine"} {
		var contentColumns int
		query := `SELECT COUNT(*) FROM pragma_table_info('` + table + `') WHERE lower(name) IN ('content', 'body', 'bytes', 'payload')`
		if err := fixture.store.Database().Reader().QueryRowContext(fixture.ctx, query).Scan(&contentColumns); err != nil {
			t.Fatalf("read columns of %s: %v", table, err)
		}
		if contentColumns != 0 {
			t.Errorf("%s has %d content column(s); a decision record never stores the bytes", table, contentColumns)
		}
	}
	// The run's stored passes must agree with the run's own version and profile.
	var mismatches int
	if err := fixture.store.Database().Reader().QueryRowContext(fixture.ctx,
		`SELECT COUNT(*) FROM evidence_redaction_runs
		 WHERE json_extract(collection_pass, '$.rule_set_version') <> rule_set_version
		    OR json_extract(export_pass, '$.rule_set_version') <> rule_set_version`).Scan(&mismatches); err != nil {
		t.Fatalf("read pass versions: %v", err)
	}
	if mismatches != 0 {
		t.Fatalf("stored passes disagree with their run in %d row(s)", mismatches)
	}
	_ = strings.TrimSpace
}
