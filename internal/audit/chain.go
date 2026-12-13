// Package audit implements the append-only audit hash chain, signed checkpoints and
// external anchoring seam owned by Issue #33.
//
// It deliberately contains no SQL and no application authorization. Persistence supplies a
// Record built from exactly the bytes it stores; the application service supplies actors and
// verifies signatures. Keeping the canonical encoding in one package is what lets an offline
// verifier recompute the same hash without importing the store.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// SchemaVersion is the canonical audit-chain encoding version.
//
// A verifier refuses an unknown version instead of guessing: an older encoding has different
// field coverage and would silently accept a record whose task/export linkage was never
// hashed.
const SchemaVersion = 1

// GenesisHash is the predecessor of the first chained event.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

const chainDomain = "fleetops-audit-chain-v1"

var (
	hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ErrInvalidRecord reports an event or checkpoint that cannot be canonicalized.
var ErrInvalidRecord = errors.New("audit record is not canonical")

// Record is one audit row in the exact string form the store persists.
//
// The JSON columns are carried as their stored text rather than decoded maps. Re-encoding a
// decoded map could normalise a number or key order and produce a hash that no longer matches
// what an operator can read from the database, so the canonical input is the stored bytes.
type Record struct {
	Sequence              int64
	ID                    string
	OccurredAt            string
	RecordedAt            string
	Action                string
	Outcome               string
	ActorKind             string
	ActorID               string
	OwningUserID          string
	AgentID               string
	CredentialFingerprint string
	TargetJSON            string
	TaskID                string
	PlanID                string
	ExportID              string
	RequestID             string
	Transport             string
	SourceIP              string
	UserAgent             string
	Sensitivity           string
	RedactionProfile      string
	RedactionRulesJSON    string
	RedactedFieldsJSON    string
	RedactedFieldCount    int64
	DetailJSON            string
	PrevHash              string
	Hash                  string
	CheckpointID          string
}

// canonicalRecord is the byte-stable projection covered by the chain hash.
//
// Field order is fixed by the struct declaration and every value is a string or an integer,
// so encoding/json cannot introduce map ordering or float formatting differences.
type canonicalRecord struct {
	SchemaVersion         int    `json:"schema_version"`
	Sequence              int64  `json:"sequence"`
	ID                    string `json:"id"`
	OccurredAt            string `json:"occurred_at"`
	RecordedAt            string `json:"recorded_at"`
	Action                string `json:"action"`
	Outcome               string `json:"outcome"`
	ActorKind             string `json:"actor_kind"`
	ActorID               string `json:"actor_id"`
	OwningUserID          string `json:"owning_user_id,omitempty"`
	AgentID               string `json:"agent_id,omitempty"`
	CredentialFingerprint string `json:"credential_fingerprint,omitempty"`
	TargetJSON            string `json:"target"`
	TaskID                string `json:"task_id,omitempty"`
	PlanID                string `json:"plan_id,omitempty"`
	ExportID              string `json:"export_id,omitempty"`
	RequestID             string `json:"request_id,omitempty"`
	Transport             string `json:"transport"`
	SourceIP              string `json:"source_ip,omitempty"`
	UserAgent             string `json:"user_agent,omitempty"`
	Sensitivity           string `json:"sensitivity"`
	RedactionProfile      string `json:"redaction_profile"`
	RedactionRulesJSON    string `json:"redaction_rules"`
	RedactedFieldsJSON    string `json:"redacted_fields"`
	RedactedFieldCount    int64  `json:"redacted_field_count"`
	DetailJSON            string `json:"detail"`
	PrevHash              string `json:"prev_hash"`
	CheckpointID          string `json:"checkpoint_id,omitempty"`
}

// CanonicalRecord returns the exact bytes covered by the chain hash.
func CanonicalRecord(record Record) ([]byte, error) {
	if record.Sequence < 1 {
		return nil, fmt.Errorf("%w: sequence must be positive", ErrInvalidRecord)
	}
	if record.ID == "" || record.Action == "" || record.ActorID == "" {
		return nil, fmt.Errorf("%w: id, action and actor are required", ErrInvalidRecord)
	}
	if !isJSONObject(record.DetailJSON) {
		return nil, fmt.Errorf("%w: detail must be a JSON object", ErrInvalidRecord)
	}
	if !isJSONArray(record.TargetJSON) {
		return nil, fmt.Errorf("%w: target must be a JSON array", ErrInvalidRecord)
	}
	if !isJSONArray(record.RedactionRulesJSON) {
		return nil, fmt.Errorf("%w: redaction rules must be a JSON array", ErrInvalidRecord)
	}
	if !isJSONArray(record.RedactedFieldsJSON) {
		return nil, fmt.Errorf("%w: redacted fields must be a JSON array", ErrInvalidRecord)
	}
	return canonicalJSON(canonicalRecord{
		SchemaVersion:         SchemaVersion,
		Sequence:              record.Sequence,
		ID:                    record.ID,
		OccurredAt:            record.OccurredAt,
		RecordedAt:            record.RecordedAt,
		Action:                record.Action,
		Outcome:               record.Outcome,
		ActorKind:             record.ActorKind,
		ActorID:               record.ActorID,
		OwningUserID:          record.OwningUserID,
		AgentID:               record.AgentID,
		CredentialFingerprint: record.CredentialFingerprint,
		TargetJSON:            record.TargetJSON,
		TaskID:                record.TaskID,
		PlanID:                record.PlanID,
		ExportID:              record.ExportID,
		RequestID:             record.RequestID,
		Transport:             record.Transport,
		SourceIP:              record.SourceIP,
		UserAgent:             record.UserAgent,
		Sensitivity:           record.Sensitivity,
		RedactionProfile:      record.RedactionProfile,
		RedactionRulesJSON:    record.RedactionRulesJSON,
		RedactedFieldsJSON:    record.RedactedFieldsJSON,
		RedactedFieldCount:    record.RedactedFieldCount,
		DetailJSON:            record.DetailJSON,
		PrevHash:              record.PrevHash,
		CheckpointID:          record.CheckpointID,
	})
}

// RecordHash recomputes the chain hash from a record and its predecessor.
func RecordHash(record Record) (string, error) {
	if !ValidHash(record.PrevHash) {
		return "", fmt.Errorf("%w: prev_hash must be 64 lowercase hex characters", ErrInvalidRecord)
	}
	payload, err := CanonicalRecord(record)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(chainDomain+"\n"), payload...))
	return hex.EncodeToString(digest[:]), nil
}

// ValidHash reports whether value is a canonical chain hash.
func ValidHash(value string) bool { return hashPattern.MatchString(value) }

// canonicalJSON encodes a value without HTML escaping and without the encoder's trailing
// newline. Persistence disables HTML escaping too, so a tag such as "<prod>" hashes over the
// same bytes a reader sees in the column.
func canonicalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, fmt.Errorf("encode canonical audit payload: %w", err)
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func isJSONObject(raw string) bool {
	if !json.Valid([]byte(raw)) {
		return false
	}
	var value map[string]any
	return json.Unmarshal([]byte(raw), &value) == nil && value != nil
}

func isJSONArray(raw string) bool {
	if !json.Valid([]byte(raw)) {
		return false
	}
	var value []any
	return json.Unmarshal([]byte(raw), &value) == nil && value != nil
}

// Failure reasons reported by the verifier. They are stable machine values.
const (
	ReasonSequenceGap      = "sequence_gap"
	ReasonPrevHashMismatch = "prev_hash_mismatch"
	ReasonHashMismatch     = "hash_mismatch"
	ReasonInvalidRecord    = "invalid_record"
	ReasonMissingPrefix    = "missing_predecessor"
	ReasonCheckpoint       = "checkpoint_invalid"
)

// Break is the first unverifiable position in a chain.
type Break struct {
	Sequence int64
	EventID  string
	Reason   string
	Expected string
	Actual   string
}

// VerifyOptions supplies the explainable boundary of the retained chain.
type VerifyOptions struct {
	// ExpectedPrefixHash is the hash immediately before the first retained record. It is
	// set from a retention segment or from the legacy cutover head.
	ExpectedPrefixHash string
	// LegacyThroughSequence is the last sequence written before the v2 encoding. Records at
	// or below it are preserved but not re-hashed.
	LegacyThroughSequence int64
	// LegacyHeadHash is the legacy hash immediately before the first v2 record.
	LegacyHeadHash string
	// TruncatedPrefix reports that a retention segment removed the beginning.
	TruncatedPrefix bool
}

// VerifyReport is the low-level chain result. The application service adds signed-checkpoint
// and anchor evidence.
type VerifyReport struct {
	Status          string
	CheckedEvents   int
	FirstSequence   int64
	LastSequence    int64
	HeadHash        string
	LegacyPrefix    int64
	TruncatedPrefix bool
	FirstBroken     *Break
}

// VerifyChain recomputes every retained record and checks sequence continuity.
//
// It never trusts a stored hash: the expected predecessor starts at the supplied boundary and
// every next value is the hash computed from the previous record. A deleted row therefore
// appears as a sequence gap, an inserted row as a hash or predecessor mismatch, and a
// modified row as a hash mismatch.
func VerifyChain(records []Record, options VerifyOptions) VerifyReport {
	report := VerifyReport{
		Status:          "verified",
		LegacyPrefix:    options.LegacyThroughSequence,
		TruncatedPrefix: options.TruncatedPrefix,
	}
	if len(records) == 0 {
		report.Status = "empty"
		return report
	}
	report.FirstSequence = records[0].Sequence
	report.LastSequence = records[len(records)-1].Sequence

	expected := options.ExpectedPrefixHash
	if expected == "" {
		switch {
		case records[0].Sequence == 1:
			expected = GenesisHash
		case options.LegacyThroughSequence > 0 && records[0].Sequence == options.LegacyThroughSequence+1:
			expected = options.LegacyHeadHash
			if !ValidHash(expected) {
				report.Status = "broken"
				report.FirstBroken = &Break{
					Sequence: records[0].Sequence,
					EventID:  records[0].ID,
					Reason:   ReasonMissingPrefix,
					Expected: "legacy cutover hash",
					Actual:   expected,
				}
				return report
			}
		default:
			report.Status = "broken"
			report.FirstBroken = &Break{
				Sequence: records[0].Sequence,
				EventID:  records[0].ID,
				Reason:   ReasonMissingPrefix,
				Expected: "checkpoint or retention boundary",
				Actual:   records[0].PrevHash,
			}
			return report
		}
	}
	if !ValidHash(expected) {
		report.Status = "broken"
		report.FirstBroken = &Break{
			Sequence: records[0].Sequence,
			EventID:  records[0].ID,
			Reason:   ReasonMissingPrefix,
			Expected: "64 lowercase hex predecessor",
			Actual:   expected,
		}
		return report
	}

	for index, record := range records {
		if index > 0 {
			previous := records[index-1]
			if record.Sequence != previous.Sequence+1 {
				report.Status = "broken"
				report.FirstBroken = &Break{
					Sequence: record.Sequence,
					EventID:  record.ID,
					Reason:   ReasonSequenceGap,
					Expected: fmt.Sprintf("%d", previous.Sequence+1),
					Actual:   fmt.Sprintf("%d", record.Sequence),
				}
				return report
			}
		}
		if record.PrevHash != expected {
			report.Status = "broken"
			report.FirstBroken = &Break{
				Sequence: record.Sequence,
				EventID:  record.ID,
				Reason:   ReasonPrevHashMismatch,
				Expected: expected,
				Actual:   record.PrevHash,
			}
			return report
		}
		computed, err := RecordHash(record)
		if err != nil {
			report.Status = "broken"
			report.FirstBroken = &Break{
				Sequence: record.Sequence,
				EventID:  record.ID,
				Reason:   ReasonInvalidRecord,
				Actual:   err.Error(),
			}
			return report
		}
		if record.Hash != computed {
			report.Status = "broken"
			report.FirstBroken = &Break{
				Sequence: record.Sequence,
				EventID:  record.ID,
				Reason:   ReasonHashMismatch,
				Expected: computed,
				Actual:   record.Hash,
			}
			return report
		}
		expected = computed
		report.CheckedEvents++
	}
	report.HeadHash = expected
	switch {
	case options.TruncatedPrefix:
		report.Status = "verified_after_retention"
	case options.LegacyThroughSequence > 0:
		report.Status = "verified_with_legacy_prefix"
	}
	return report
}

// TrimForDetail bounds free-form anchor detail so a storage row cannot grow without limit.
func TrimForDetail(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 || len(value) <= limit {
		return value
	}
	return value[:limit]
}
