package evidence_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Issue #45 false-positive release against the real ClamAV adapter.
//
// The other release tests use a scripted Scanner, which proves the service's rules but not the
// adapter's behaviour. This file drives the real adapter over an in-memory clamd, because the
// defect it guards against lived in the adapter: a signature version cached for the process
// lifetime made an operator's database update invisible, so every release was refused as "the
// rescan used the same database".

// clamdDouble is an in-memory clamd that can be told to reload its signature database.
type clamdDouble struct {
	mu               sync.Mutex
	infected         bool
	engineVersion    string
	signatureVersion string
	signatureDate    string
	versionQueries   int
}

// newClamdDouble builds a double that reports one database and one verdict.
func newClamdDouble(infected bool) *clamdDouble {
	return &clamdDouble{
		infected:         infected,
		engineVersion:    "1.4.3",
		signatureVersion: "27000",
		signatureDate:    time.Now().UTC().Format("02 Jan 2006"),
	}
}

// reload makes the following replies name a newer database and a different verdict.
func (c *clamdDouble) reload(signatureVersion string, infected bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.signatureVersion = signatureVersion
	c.infected = infected
}

// queries reports how many VERSION commands were received.
func (c *clamdDouble) queries() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.versionQueries
}

// dialler adapts the double to ClamAVConfig.Dial.
func (c *clamdDouble) dialler() func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) { return &clamdConn{daemon: c}, nil }
}

// clamdConn answers the two commands the adapter sends.
type clamdConn struct {
	net.Conn
	daemon  *clamdDouble
	pending strings.Builder
	reply   string
	served  bool
}

func (c *clamdConn) Write(p []byte) (int, error) {
	c.pending.Write(p)
	command := c.pending.String()
	c.daemon.mu.Lock()
	defer c.daemon.mu.Unlock()
	switch {
	case strings.HasPrefix(command, "zVERSION"):
		c.daemon.versionQueries++
		c.reply = "ClamAV " + c.daemon.engineVersion + "/" + c.daemon.signatureVersion +
			"/" + c.daemon.signatureDate
		c.served = false
		return len(p), nil
	case strings.HasPrefix(command, "zINSTREAM"):
		// The frame is complete once the zero-length terminator arrived.
		if !strings.HasSuffix(command, "\x00\x00\x00\x00") {
			c.served = true
			return len(p), nil
		}
		if c.daemon.infected {
			c.reply = "stream: Eicar-Test-Signature FOUND"
		} else {
			c.reply = "stream: OK"
		}
		c.served = false
		return len(p), nil
	default:
		c.reply = "ERROR unknown command"
		c.served = false
		return len(p), nil
	}
}

func (c *clamdConn) Read(p []byte) (int, error) {
	if c.served {
		return 0, net.ErrClosed
	}
	c.served = true
	payload := append([]byte(c.reply), 0)
	copy(p, payload)
	return len(payload), nil
}

func (c *clamdConn) SetDeadline(time.Time) error { return nil }

func (c *clamdConn) Close() error { return nil }

// newClamAVHarness builds an evidence harness whose scanner is the real ClamAV adapter.
func newClamAVHarness(t *testing.T, daemon *clamdDouble) *redactionHarness {
	t.Helper()
	scanner, err := redaction.NewClamAVScanner(redaction.ClamAVConfig{
		Address:         "127.0.0.1:3310",
		Timeout:         5 * time.Second,
		VersionCacheTTL: time.Hour,
		Dial:            daemon.dialler(),
	})
	if err != nil {
		t.Fatalf("build ClamAV adapter: %v", err)
	}
	return newRedactionHarness(t, scanner)
}

// TestEvidenceQuarantineReleaseSeesAnUpdatedSignatureDatabase proves the whole false-positive flow
// works against the real adapter: quarantined under one database, released after the operator
// reloads a newer one, even though the adapter's version cache has not expired.
func TestEvidenceQuarantineReleaseSeesAnUpdatedSignatureDatabase(t *testing.T) {
	quarantined := []byte("malware fixture\n")
	daemon := newClamdDouble(true)
	h := newClamAVHarness(t, daemon)
	snapshot := h.collectSnapshot(t)

	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", string(quarantined))))
	if run.QuarantinedCount() != 1 {
		t.Fatalf("quarantined = %d, want 1", run.QuarantinedCount())
	}
	if run.Quarantine[0].OriginalSignatureVersion != "27000" {
		t.Fatalf("quarantine database = %q, want the engine's 27000",
			run.Quarantine[0].OriginalSignatureVersion)
	}
	attachmentID := run.Attachments[0].ID

	freshOwner := ownerRoleActor(t)
	freshOwner.StepUpMethod = contract.StepUpMethodWebauthn
	freshOwner.StepUpAt = evidenceNow.Add(-time.Minute)
	request := app.QuarantineReleaseRequest{
		RunID: run.ID, AttachmentID: attachmentID,
		Reason:  "verified false positive against an updated signature database",
		Content: quarantined,
	}

	// Before the update the same database still detects the file, so the release is refused and
	// nothing is written.
	assertReleaseError(t, releaseErr(h.service.ReleaseQuarantine(h.ctx, freshOwner, request)),
		app.AuthCodePreconditionFailed)
	releases, err := h.store.EvidenceRedaction().ListQuarantineReleases(h.ctx, run.ID, attachmentID)
	if err != nil {
		t.Fatalf("ListQuarantineReleases: %v", err)
	}
	if len(releases) != 0 {
		t.Fatalf("a refused release was stored: %+v", releases)
	}

	// The operator reloads the signature database; the file is now a known false positive. The cache
	// still holds the old version, so this only works if the release forces a re-read.
	queries := daemon.queries()
	daemon.reload("27001", false)
	release, err := h.service.ReleaseQuarantine(h.ctx, freshOwner, request)
	if err != nil {
		t.Fatalf("ReleaseQuarantine after a database update: %v", err)
	}
	if release.RescanSignatureVersion != "27001" {
		t.Fatalf("release database = %q, want the reloaded 27001", release.RescanSignatureVersion)
	}
	if daemon.queries() <= queries {
		t.Fatal("the release did not re-read the signature database")
	}
	if release.RescanStatus != domain.ScanStatusClean {
		t.Fatalf("rescan status = %q, want clean", release.RescanStatus)
	}
	// The detection and its database version are still stored beside the release.
	stored, err := h.service.GetRedactionRun(h.ctx, ownerActor(t), run.ID)
	if err != nil {
		t.Fatalf("GetRedactionRun: %v", err)
	}
	if len(stored.Quarantine) != 1 || stored.Quarantine[0].OriginalSignatureVersion != "27000" {
		t.Fatalf("the original detection was lost: %+v", stored.Quarantine)
	}
}

// TestEvidenceQuarantineRefusesAHitWithoutADatabaseVersion proves the two halves of the rule agree:
// a hit the adapter cannot attribute to a signature database is refused at the adapter, so it never
// reaches the quarantine model that requires the version. The file is then excluded from the package
// as a failed scan rather than quarantined, which is the fail-closed outcome — nothing invalid is
// written and nothing unexamined is packaged.
func TestEvidenceQuarantineRefusesAHitWithoutADatabaseVersion(t *testing.T) {
	quarantined := []byte("malware fixture\n")
	daemon := newClamdDouble(true)
	// The engine reports a version string with no signature database in it.
	daemon.signatureVersion = ""
	daemon.signatureDate = ""
	h := newClamAVHarness(t, daemon)
	snapshot := h.collectSnapshot(t)

	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/eicar.txt", string(quarantined))))
	if run.Attachments[0].Scan.Status != domain.ScanStatusFailed {
		t.Fatalf("scan status = %q, want failed for a hit with no database version",
			run.Attachments[0].Scan.Status)
	}
	if run.Attachments[0].Status != contract.ManifestEntryStatusExcluded {
		t.Fatalf("decision = %q, want excluded", run.Attachments[0].Status)
	}
	// Nothing was quarantined, because a quarantine entry cannot name the database that flagged the
	// file — and the schema refuses one without it.
	if run.QuarantinedCount() != 0 {
		t.Fatalf("quarantined = %d, want 0 when the database version is unknown", run.QuarantinedCount())
	}
	var invalid int
	if err := h.store.Database().Reader().QueryRowContext(h.ctx,
		"SELECT COUNT(*) FROM evidence_quarantine WHERE run_id = ?", run.ID).Scan(&invalid); err != nil {
		t.Fatalf("count quarantine rows: %v", err)
	}
	if invalid != 0 {
		t.Fatalf("quarantine rows = %d, want 0", invalid)
	}
}

// TestEvidenceRedactionRecordsTheSignatureDatabaseAge proves the staleness bound reaches the stored
// decision: the run records the database date and the stale flag the adapter computed, so an
// operator can see that a verdict came from an old database without re-deriving anything.
func TestEvidenceRedactionRecordsTheSignatureDatabaseAge(t *testing.T) {
	daemon := newClamdDouble(false)
	// A database last updated thirty days ago, well past the seven-day bound.
	daemon.signatureDate = time.Now().UTC().Add(-30 * 24 * time.Hour).Format("02 Jan 2006")
	h := newClamAVHarness(t, daemon)
	snapshot := h.collectSnapshot(t)
	run, _ := prepare(t, h, ownerActor(t),
		prepareRequest(t, snapshot, textAttachmentInput("att-1", "notes/readme.txt", "ordinary text\n")))

	scan := run.Attachments[0].Scan
	if scan.SignatureDate == nil {
		t.Fatalf("the stored decision has no signature date: %+v", scan)
	}
	if !scan.SignatureStale {
		t.Fatalf("a thirty-day-old database was not recorded stale: %+v", scan)
	}
	if scan.SignatureVersion != "27000" {
		t.Fatalf("signature version = %q", scan.SignatureVersion)
	}
	// The flag survives the round trip, so the report an operator reads is the one the scanner wrote.
	stored, err := h.service.GetRedactionRun(h.ctx, ownerActor(t), run.ID)
	if err != nil {
		t.Fatalf("GetRedactionRun: %v", err)
	}
	if !stored.Attachments[0].Scan.SignatureStale {
		t.Fatal("the stale flag was lost in storage")
	}
	if stored.Attachments[0].Scan.SignatureDate == nil {
		t.Fatal("the signature date was lost in storage")
	}
}
