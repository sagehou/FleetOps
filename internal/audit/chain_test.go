package audit_test

import (
	"strings"
	"testing"

	auditcore "github.com/sagehou/FleetOps/internal/audit"
	"github.com/sagehou/FleetOps/internal/identity"
)

func chainedRecords(t *testing.T) []auditcore.Record {
	t.Helper()
	records := make([]auditcore.Record, 0, 3)
	previous := auditcore.GenesisHash
	for index := 1; index <= 3; index++ {
		record := auditcore.Record{
			Sequence:           int64(index),
			ID:                 strings.Repeat("a", 36),
			OccurredAt:         "2026-01-01T00:00:00.000000000Z",
			RecordedAt:         "2026-01-01T00:00:00.000000000Z",
			Action:             "auth.login.succeeded",
			Outcome:            "success",
			ActorKind:          "user",
			ActorID:            strings.Repeat("b", 36),
			TargetJSON:         "[]",
			Transport:          "rest",
			Sensitivity:        "internal",
			RedactionProfile:   "standard",
			RedactionRulesJSON: "[]",
			RedactedFieldsJSON: "[]",
			DetailJSON:         "{}",
			PrevHash:           previous,
		}
		hash, err := auditcore.RecordHash(record)
		if err != nil {
			t.Fatalf("hash record %d: %v", index, err)
		}
		record.Hash = hash
		records = append(records, record)
		previous = hash
	}
	return records
}

func TestAuditChainVerifierDetectsInsertDeleteReorderAndTamper(t *testing.T) {
	t.Parallel()
	records := chainedRecords(t)
	report := auditcore.VerifyChain(records, auditcore.VerifyOptions{})
	if report.Status != "verified" || report.CheckedEvents != 3 {
		t.Fatalf("clean chain = %+v", report)
	}

	tampered := append([]auditcore.Record(nil), records...)
	tampered[1].Action = "auth.login.tampered"
	report = auditcore.VerifyChain(tampered, auditcore.VerifyOptions{})
	if report.FirstBroken == nil || report.FirstBroken.Sequence != 2 ||
		report.FirstBroken.Reason != auditcore.ReasonHashMismatch {
		t.Fatalf("tampered chain = %+v", report)
	}

	deleted := []auditcore.Record{records[0], records[2]}
	report = auditcore.VerifyChain(deleted, auditcore.VerifyOptions{})
	if report.FirstBroken == nil || report.FirstBroken.Sequence != 3 ||
		report.FirstBroken.Reason != auditcore.ReasonSequenceGap {
		t.Fatalf("deleted chain = %+v", report)
	}

	reordered := []auditcore.Record{records[1], records[0], records[2]}
	report = auditcore.VerifyChain(reordered, auditcore.VerifyOptions{ExpectedPrefixHash: auditcore.GenesisHash})
	if report.FirstBroken == nil || report.FirstBroken.Sequence != 2 ||
		report.FirstBroken.Reason != auditcore.ReasonPrevHashMismatch {
		t.Fatalf("reordered chain = %+v", report)
	}

	inserted := append([]auditcore.Record(nil), records...)
	extra := records[2]
	extra.Sequence = 4
	extra.ID = strings.Repeat("c", 36)
	extra.PrevHash = records[2].Hash
	extra.Hash = records[2].Hash
	inserted = append(inserted, extra)
	report = auditcore.VerifyChain(inserted, auditcore.VerifyOptions{})
	if report.FirstBroken == nil || report.FirstBroken.Sequence != 4 ||
		report.FirstBroken.Reason != auditcore.ReasonHashMismatch {
		t.Fatalf("inserted chain = %+v", report)
	}
}

func TestAuditCheckpointChainRejectsReorderedCheckpoint(t *testing.T) {
	t.Parallel()
	key, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer := identity.PurposeSigner{Key: key, Purpose: identity.SigningContextAuditCheckpoint}
	verifier := identity.PurposeVerifier{Purpose: identity.SigningContextAuditCheckpoint, KeyID: key.Fingerprint}
	first, err := auditcore.BuildCheckpoint(auditcore.CheckpointPayload{
		CheckpointID:           strings.Repeat("1", 36),
		Sequence:               2,
		EventHash:              strings.Repeat("2", 64),
		PreviousCheckpointHash: auditcore.GenesisHash,
		CreatedAt:              "2026-01-01T00:00:00.000000000Z",
	}, signer)
	if err != nil {
		t.Fatalf("sign first checkpoint: %v", err)
	}
	second, err := auditcore.BuildCheckpoint(auditcore.CheckpointPayload{
		CheckpointID:           strings.Repeat("3", 36),
		Sequence:               4,
		EventHash:              strings.Repeat("4", 64),
		PreviousCheckpointID:   first.ID,
		PreviousCheckpointHash: first.PayloadHash,
		CreatedAt:              "2026-01-01T00:00:01.000000000Z",
	}, signer)
	if err != nil {
		t.Fatalf("sign second checkpoint: %v", err)
	}
	if issue := auditcore.VerifyCheckpointChain([]auditcore.Checkpoint{first, second}, verifier); issue != nil {
		t.Fatalf("valid checkpoint chain rejected: %+v", issue)
	}
	if issue := auditcore.VerifyCheckpointChain([]auditcore.Checkpoint{second, first}, verifier); issue == nil {
		t.Fatal("reordered checkpoint chain was accepted")
	}
}

func TestAuditRedactionRecordsPathsNotValues(t *testing.T) {
	t.Parallel()
	secretKey := "pass" + "word"
	secretValue := "test-only" + "-secret" + "-value"
	detail := map[string]any{
		secretKey: secretValue,
		"note":    "Authorization: Bearer " + secretValue,
		"header":  "Cookie: session=" + secretValue,
		"nested":  map[string]any{"api_key": secretValue},
	}
	sanitized, proof := auditcore.RedactDetail(detail)
	if proof.Count < 4 {
		t.Fatalf("redaction proof = %+v", proof)
	}
	if sanitized[secretKey] != "[REDACTED]" {
		t.Fatalf("credential key was not redacted: %+v", sanitized)
	}
	if strings.Contains(sanitized["note"].(string), secretValue) {
		t.Fatalf("bearer token survived: %q", sanitized["note"])
	}
	if strings.Contains(sanitized["header"].(string), secretValue) {
		t.Fatalf("cookie header survived: %q", sanitized["header"])
	}
	if proof.Paths[0] == "" {
		t.Fatalf("redaction path is empty: %+v", proof.Paths)
	}
}
