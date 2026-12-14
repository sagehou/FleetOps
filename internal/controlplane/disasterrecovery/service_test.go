package disasterrecovery_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/controlplane/disasterrecovery"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

const (
	testUserID  = domain.UserID("81111111-1111-1111-1111-111111111111")
	testNodeID  = domain.NodeID("82222222-2222-2222-2222-222222222222")
	testAgentID = domain.AgentIdentityID("83333333-3333-3333-3333-333333333333")
)

func fixedNow() domain.Timestamp {
	return time.Date(2026, 1, 8, 12, 0, 0, 0, time.UTC)
}

type fixture struct {
	t         *testing.T
	dir       string
	store     *sqlitestore.Store
	service   *disasterrecovery.Service
	dbPath    string
	drillRoot string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	dbPath := filepath.Join(dir, "data", "fleetops.db")
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             dbPath,
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore", "store"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{ID: testUserID, Username: "dr-owner"}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(testNodeID, "dr-host", fixedNow())
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(testAgentID, testNodeID, "fingerprint-"+testAgentID,
		contract.AgentKeyAlgorithmMLDsaX65, fixedNow())
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, testUserID); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", fixedNow()); err != nil {
		t.Fatalf("activate identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store identity: %v", err)
	}
	seedCredential(t, store)

	drillRoot := filepath.Join(dir, "disaster-recovery", "drills")
	service, err := disasterrecovery.New(disasterrecovery.Config{
		Store:     store,
		Directory: filepath.Join(dir, "disaster-recovery", "batches"),
		DrillRoot: drillRoot,
		ProductionPaths: []string{
			dbPath,
			filepath.Join(dir, "backups"),
			filepath.Join(dir, "restore"),
		},
		Retain: 3,
		Clock:  fixedClock{},
		NewID:  newSequenceIDs("batch-"),
	})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	return &fixture{t: t, dir: dir, store: store, service: service, dbPath: dbPath, drillRoot: drillRoot}
}

func seedCredential(t *testing.T, store *sqlitestore.Store) {
	t.Helper()
	ctx := context.Background()
	secretHash := hex.EncodeToString(sum256("top-secret-token-value"))
	credential := domain.AgentCredential{
		ID:        domain.CredentialID("94444444-4444-4444-4444-444444444444"),
		AgentID:   testAgentID,
		Kind:      domain.CredentialKindStaticToken,
		Name:      "dr-token",
		Status:    domain.CredentialStatusActive,
		CreatedBy: testUserID,
		CreatedAt: fixedNow(),
		UpdatedAt: fixedNow(),
		Secrets: []domain.CredentialSecret{{
			Hash:        secretHash,
			Fingerprint: "fingerprint-secret",
			Purpose:     domain.CredentialSecretPurposeStaticToken,
			CreatedAt:   fixedNow(),
		}},
	}
	if err := store.Credentials().CreateCredential(ctx, credential); err != nil {
		t.Fatalf("create credential: %v", err)
	}
}

type fixedClock struct{}

func (fixedClock) Now() domain.Timestamp { return fixedNow() }

type sequenceIDs struct {
	prefix  string
	counter int
}

func newSequenceIDs(prefix string) func() (string, error) {
	s := &sequenceIDs{prefix: prefix}
	return s.next
}

func (s *sequenceIDs) next() (string, error) {
	s.counter++
	return fmt.Sprintf("%s%06d", s.prefix, s.counter), nil
}

func (f *fixture) createBatch(t *testing.T) domain.DRBatch {
	t.Helper()
	batch, err := f.service.CreateBatch(context.Background(), "acceptance test")
	if err != nil {
		t.Fatalf("create batch: %v", err)
	}
	if batch.Status != domain.DRBatchAvailable {
		t.Fatalf("batch status = %s (%s), want available", batch.Status, batch.Detail)
	}
	if len(batch.Members) != 2 {
		t.Fatalf("batch has %d members, want 2", len(batch.Members))
	}
	return batch
}

func (f *fixture) memberPath(batch domain.DRBatch, name string) string {
	member, ok := batch.Member(name)
	if !ok {
		f.t.Fatalf("batch %s has no %s member", batch.ID, name)
	}
	return member.Path
}

// TestBatchMissingMemberIsUnavailable proves a batch with a missing half is downgraded to
// unavailable instead of still claiming to be a usable restore point.
func TestBatchMissingMemberIsUnavailable(t *testing.T) {
	f := newFixture(t)
	batch := f.createBatch(t)

	// Removing the application-state member makes the pair incomplete.
	statePath := f.memberPath(batch, domain.DRMemberApplicationState)
	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove state member: %v", err)
	}
	reloaded, err := f.service.Batch(context.Background(), batch.ID)
	if err != nil {
		t.Fatalf("load batch: %v", err)
	}
	if reloaded.Status != domain.DRBatchUnavailable {
		t.Fatalf("batch status = %s, want unavailable after a missing member", reloaded.Status)
	}
	if reloaded.ErrorCode != domain.DRCodeStateSnapshotUnavailable {
		t.Fatalf("error code = %q, want %q", reloaded.ErrorCode, domain.DRCodeStateSnapshotUnavailable)
	}

	// A fresh batch that loses its database member must use a different code.
	batch = f.createBatch(t)
	dbPath := f.memberPath(batch, domain.DRMemberDatabase)
	if err := os.Remove(dbPath); err != nil {
		t.Fatalf("remove database member: %v", err)
	}
	reloaded, err = f.service.Batch(context.Background(), batch.ID)
	if err != nil {
		t.Fatalf("load batch: %v", err)
	}
	if reloaded.Status != domain.DRBatchUnavailable {
		t.Fatalf("batch status = %s, want unavailable after a missing database member", reloaded.Status)
	}
	if reloaded.ErrorCode != domain.DRCodeSnapshotUnavailable {
		t.Fatalf("error code = %q, want %q", reloaded.ErrorCode, domain.DRCodeSnapshotUnavailable)
	}
}

// TestShadowDrillClosedLoop proves a batch restores into a shadow target, verifies both members and
// removes the shadow tree.
func TestShadowDrillClosedLoop(t *testing.T) {
	f := newFixture(t)
	batch := f.createBatch(t)
	drill, err := f.service.Drill(context.Background(), batch.ID)
	if err != nil {
		t.Fatalf("drill: %v", err)
	}
	if drill.Status != domain.DRDrillSucceeded {
		t.Fatalf("drill status = %s (%s), want succeeded", drill.Status, drill.Detail)
	}
	if !drill.DatabaseVerified || !drill.StateVerified || !drill.CleanupRemoved {
		t.Fatalf("drill verification = db=%v state=%v cleanup=%v",
			drill.DatabaseVerified, drill.StateVerified, drill.CleanupRemoved)
	}
	if drill.SchemaVersion != batch.SchemaVersion {
		t.Fatalf("drill ledger %d != batch ledger %d", drill.SchemaVersion, batch.SchemaVersion)
	}
	if drill.NodeShards != batch.NodeShards || drill.NodeShards < 1 {
		t.Fatalf("drill node shards = %d, want %d", drill.NodeShards, batch.NodeShards)
	}
	if _, statErr := os.Stat(drill.ShadowRoot); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("shadow target %s was not cleaned up (stat=%v)", drill.ShadowRoot, statErr)
	}
}

// TestRestoreDoesNotOverwriteProduction proves the target guard refuses the live database and a
// non-empty directory without touching either.
func TestRestoreDoesNotOverwriteProduction(t *testing.T) {
	f := newFixture(t)
	batch := f.createBatch(t)

	before := digestFile(f.dbPath)
	if _, err := f.service.RestoreShadowAt(context.Background(), batch.ID, f.dbPath); err == nil {
		t.Fatal("restoring into the live database file was not refused")
	} else if code := disasterrecovery.CodeOf(err); code != domain.DRCodeRestoreTargetUnavailable {
		t.Fatalf("live database target error code = %q, want %q", code, domain.DRCodeRestoreTargetUnavailable)
	}
	if after := digestFile(f.dbPath); after != before {
		t.Fatalf("live database digest changed from %s to %s", before, after)
	}

	nonEmpty := filepath.Join(f.dir, "non-empty-target")
	if err := os.MkdirAll(nonEmpty, 0o700); err != nil {
		t.Fatalf("create non-empty target: %v", err)
	}
	keep := filepath.Join(nonEmpty, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep me"), 0o600); err != nil {
		t.Fatalf("write keep file: %v", err)
	}
	if _, err := f.service.RestoreShadowAt(context.Background(), batch.ID, nonEmpty); err == nil {
		t.Fatal("restoring into a non-empty directory was not refused")
	} else if code := disasterrecovery.CodeOf(err); code != domain.DRCodeRestoreTargetUnavailable {
		t.Fatalf("non-empty target error code = %q, want %q", code, domain.DRCodeRestoreTargetUnavailable)
	}
	if data, err := os.ReadFile(keep); err != nil || string(data) != "keep me" {
		t.Fatalf("refused target was modified: data=%q err=%v", data, err)
	}
}

// TestChecksumFailureHasStableCode proves a tampered member produces a stable verification failure
// rather than a silently accepted batch.
func TestChecksumFailureHasStableCode(t *testing.T) {
	f := newFixture(t)
	batch := f.createBatch(t)
	statePath := f.memberPath(batch, domain.DRMemberApplicationState)
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state member: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("state member is empty")
	}
	data[0] ^= 0xff
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatalf("tamper state member: %v", err)
	}
	_, drillErr := f.service.Drill(context.Background(), batch.ID)
	if drillErr == nil {
		t.Fatal("tampered batch was drilled as if intact")
	}
	if code := disasterrecovery.CodeOf(drillErr); code != domain.DRCodeVerificationFailed {
		t.Fatalf("error code = %q, want %q", code, domain.DRCodeVerificationFailed)
	}
}

// TestWorkflowStopsOnStepFailureAndKeepsEvidence proves a failed step stops the workflow, does not
// run the later steps, and persists every completed checkpoint.
func TestWorkflowStopsOnStepFailureAndKeepsEvidence(t *testing.T) {
	f := newFixture(t)
	ops := &fakeWorkflowOps{failAt: domain.DRStepRestoreTarget}
	run, err := f.service.RunWorkflow(context.Background(), ops)
	if err == nil {
		t.Fatal("workflow returned no error for a failing step")
	}
	if run.Status != domain.DRWorkflowFailed {
		t.Fatalf("run status = %s, want failed", run.Status)
	}
	if run.FailedStep != domain.DRStepRestoreTarget {
		t.Fatalf("failed step = %q, want %q", run.FailedStep, domain.DRStepRestoreTarget)
	}
	names := make([]string, 0, len(run.Steps))
	for _, step := range run.Steps {
		names = append(names, step.Name+":"+step.Status)
	}
	want := []string{
		domain.DRStepStopWrites + ":" + domain.DRStepSucceeded,
		domain.DRStepTakeSnapshot + ":" + domain.DRStepSucceeded,
		domain.DRStepBackup + ":" + domain.DRStepSucceeded,
		domain.DRStepRestoreTarget + ":" + domain.DRStepFailed,
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("persisted steps = %v, want %v", names, want)
	}
	for _, step := range run.Steps {
		if step.Evidence == nil {
			t.Fatalf("step %s has no evidence", step.Name)
		}
	}
	if !ops.resumed {
		t.Fatal("workflow did not resume writes after a post-freeze failure")
	}
	// The run must be re-readable from storage, not only from memory.
	stored, err := f.store.DisasterRecovery().GetWorkflowRun(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("reload workflow: %v", err)
	}
	if stored.Status != domain.DRWorkflowFailed || len(stored.Steps) != len(run.Steps) {
		t.Fatalf("stored workflow = status %s, steps %d", stored.Status, len(stored.Steps))
	}
	if !strings.Contains(stored.Detail, "cleanup") {
		t.Fatalf("cleanup resume evidence is not recorded: %q", stored.Detail)
	}
}

// TestWorkflowBackupEngineUnavailableIsDistinct proves a failing off-host copy is reported with its
// own stable code and stops the workflow before the shadow restore.
func TestWorkflowBackupEngineUnavailableIsDistinct(t *testing.T) {
	f := newFixture(t)
	ops := &fakeWorkflowOps{failAt: domain.DRStepBackup}
	run, err := f.service.RunWorkflow(context.Background(), ops)
	if err == nil {
		t.Fatal("workflow returned no error for a failing backup")
	}
	if run.Status != domain.DRWorkflowFailed || run.FailedStep != domain.DRStepBackup {
		t.Fatalf("run = status %s failed step %q", run.Status, run.FailedStep)
	}
	if run.ErrorCode != domain.DRCodeBackupEngineUnavailable {
		t.Fatalf("error code = %q, want %q", run.ErrorCode, domain.DRCodeBackupEngineUnavailable)
	}
	for _, step := range run.Steps {
		if step.Name == domain.DRStepRestoreTarget || step.Name == domain.DRStepVerify {
			t.Fatalf("step %s ran after the backup failed", step.Name)
		}
	}
	if !ops.resumed {
		t.Fatal("writes were not resumed after the backup failed")
	}
}

// TestBatchListIsReadable proves the batch list carries id, time, members, sizes, checksums and
// status, with the latest drill attached.
func TestBatchListIsReadable(t *testing.T) {
	f := newFixture(t)
	first := f.createBatch(t)
	second := f.createBatch(t)
	if _, err := f.service.Drill(context.Background(), second.ID); err != nil {
		t.Fatalf("drill: %v", err)
	}
	batches, err := f.service.ListBatches(context.Background(), 10)
	if err != nil {
		t.Fatalf("list batches: %v", err)
	}
	if len(batches) != 2 {
		t.Fatalf("listed %d batches, want 2", len(batches))
	}
	// The drill is newest, so it is listed first.
	if batches[0].ID != second.ID {
		t.Fatalf("newest batch = %s, want %s", batches[0].ID, second.ID)
	}
	if batches[0].LastDrill == nil || batches[0].LastDrill.Status != domain.DRDrillSucceeded {
		t.Fatalf("latest drill is missing or not succeeded: %+v", batches[0].LastDrill)
	}
	for _, batch := range batches {
		if batch.CreatedAt.IsZero() || batch.Status != domain.DRBatchAvailable {
			t.Fatalf("batch %s is not readable: %+v", batch.ID, batch)
		}
		if batch.TotalSizeBytes <= 0 {
			t.Fatalf("batch %s has no size", batch.ID)
		}
		if len(batch.Members) != 2 {
			t.Fatalf("batch %s has %d members", batch.ID, len(batch.Members))
		}
		for _, member := range batch.Members {
			if member.SHA256 == "" || member.SizeBytes <= 0 {
				t.Fatalf("member %s is missing its checksum or size", member.Name)
			}
		}
	}
	if first.ID == second.ID {
		t.Fatal("two batches share an id")
	}
}

// TestPruneKeepsLastN proves retention removes older batches and their files while keeping the newest
// N, and that a batch with a running drill is skipped.
func TestPruneKeepsLastN(t *testing.T) {
	f := newFixture(t)
	var ids []string
	for index := 0; index < 4; index++ {
		batch := f.createBatch(t)
		ids = append(ids, batch.ID)
	}
	// Hold the oldest batch's drill running so it cannot be pruned.
	oldest := ids[0]
	running, err := f.service.RestoreShadow(context.Background(), oldest)
	if err != nil {
		t.Fatalf("start running drill: %v", err)
	}
	outcome, pruneErr := f.service.Prune(context.Background(), 2)
	if pruneErr != nil {
		t.Fatalf("prune: %v", err)
	}
	if len(outcome.Pruned) != 1 {
		t.Fatalf("pruned %d batches, want 1 (the two newest and the running-drill one survive)",
			len(outcome.Pruned))
	}
	if outcome.Pruned[0] != ids[1] {
		t.Fatalf("pruned %s, want %s", outcome.Pruned[0], ids[1])
	}
	batches, err := f.service.ListBatches(context.Background(), 10)
	if err != nil {
		t.Fatalf("list batches after prune: %v", err)
	}
	remaining := map[string]bool{}
	for _, batch := range batches {
		remaining[batch.ID] = true
	}
	for _, id := range []string{ids[0], ids[2], ids[3]} {
		if !remaining[id] {
			t.Fatalf("batch %s should survive retention", id)
		}
	}
	if remaining[ids[1]] {
		t.Fatalf("batch %s should have been pruned", ids[1])
	}
	if _, err := os.Stat(filepath.Join(f.service.Directory(), "batch-"+ids[1])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pruned batch directory still exists")
	}
	if _, err := os.Stat(filepath.Join(f.service.Directory(), "batch-"+oldest)); err != nil {
		t.Fatalf("running-drill batch directory was removed: %v", err)
	}
	_ = running
}

// TestApplicationStateContainsNoCredentialSecrets proves the application-state half references
// credentials without serialising a secret value.
func TestApplicationStateContainsNoCredentialSecrets(t *testing.T) {
	f := newFixture(t)
	batch := f.createBatch(t)
	statePath := f.memberPath(batch, domain.DRMemberApplicationState)
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state member: %v", err)
	}
	secretHash := hex.EncodeToString(sum256("top-secret-token-value"))
	if strings.Contains(string(data), secretHash) {
		t.Fatal("application-state document contains a credential secret hash")
	}
	for _, needle := range []string{"top-secret-token-value", "Hash", "secret_hash"} {
		if strings.Contains(string(data), needle) {
			t.Fatalf("application-state document contains secret-looking field %q", needle)
		}
	}
	if !strings.Contains(string(data), testNodeID) || !strings.Contains(string(data), testAgentID) {
		t.Fatal("application-state document does not carry the node and agent references")
	}
}

func sum256(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func fixedNowPtr() *domain.Timestamp {
	value := fixedNow()
	return &value
}

func digestFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Workflow test doubles
// ---------------------------------------------------------------------------

type fakeWorkflowOps struct {
	failAt    string
	resumed   bool
	drill     domain.DRDrill
	snapshots int
}

func (o *fakeWorkflowOps) StopWrites(context.Context) (string, map[string]any, error) {
	return "freeze-token", map[string]any{"freeze_file": "/tmp/freeze"}, nil
}

func (o *fakeWorkflowOps) TakeSnapshot(context.Context) (domain.DRBatch, error) {
	o.snapshots++
	return domain.DRBatch{
		ID:     "batch-test",
		Status: domain.DRBatchAvailable,
		Members: []domain.DRBatchMember{
			{Name: domain.DRMemberDatabase, Path: "/tmp/db", SHA256: hex.EncodeToString(sum256("db")), SizeBytes: 4},
			{Name: domain.DRMemberApplicationState, Path: "/tmp/state", SHA256: hex.EncodeToString(sum256("state")), SizeBytes: 5},
		},
	}, nil
}

func (o *fakeWorkflowOps) Backup(context.Context, domain.DRBatch) (map[string]any, error) {
	if o.failAt == domain.DRStepBackup {
		return nil, errors.New("off-host engine is unreachable")
	}
	return map[string]any{"off_host": "local"}, nil
}

func (o *fakeWorkflowOps) RestoreTarget(context.Context, domain.DRBatch) (domain.DRDrill, error) {
	if o.failAt == domain.DRStepRestoreTarget {
		return domain.DRDrill{}, errors.New("restore target is unavailable")
	}
	o.drill = domain.DRDrill{
		ID: "drill-test", BatchID: "batch-test", Status: domain.DRDrillRunning,
		StartedAt: fixedNow(), ShadowRoot: "/tmp/shadow",
	}
	return o.drill, nil
}

func (o *fakeWorkflowOps) Verify(_ context.Context, drill domain.DRDrill) (domain.DRDrill, map[string]any, error) {
	drill.Status = domain.DRDrillSucceeded
	drill.DatabaseVerified = true
	drill.StateVerified = true
	drill.CleanupRemoved = true
	drill.FinishedAt = fixedNowPtr()
	return drill, map[string]any{"verified": true}, nil
}

func (o *fakeWorkflowOps) ResumeWrites(context.Context, string) (map[string]any, error) {
	o.resumed = true
	return map[string]any{"resumed": true}, nil
}
