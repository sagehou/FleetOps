package disasterrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// StateDocumentVersion is the schema of the application-state document.
const StateDocumentVersion = 1

// StateDocument is the application half of one backup batch.
//
// It is deliberately a single canonical JSON file rather than a directory of arbitrary shard
// files. A single file keeps the member checksum a single SHA-256, makes the state readable with
// any JSON tool, and lets the drill read it without a custom archive codec. The per-node shards are
// still first-class: each shard carries its own checksum, so a damaged shard can be reported
// without the whole document failing with no detail.
//
// The document is an application projection, not a secret store. It contains node configuration,
// public Agent identities, credential references, configuration fingerprints and Resource Graph
// relationships. It never contains a secret value, a token hash or a private key.
type StateDocument struct {
	Version       int          `json:"version"`
	BatchID       string       `json:"batch_id"`
	CreatedAt     string       `json:"created_at"`
	SchemaVersion int64        `json:"schema_version"`
	NodeShards    int          `json:"node_shards"`
	ContentDigest string       `json:"content_digest"`
	Shards        []StateShard `json:"shards"`
}

// StateShard is the application-state projection of one managed node.
type StateShard struct {
	NodeID             string                 `json:"node_id"`
	DisplayName        string                 `json:"display_name"`
	Hostname           string                 `json:"hostname,omitempty"`
	Status             string                 `json:"status"`
	NodeGroupID        string                 `json:"node_group_id,omitempty"`
	AgentRegistered    bool                   `json:"agent_registered"`
	Tags               []string               `json:"tags,omitempty"`
	Platform           *StatePlatform         `json:"platform,omitempty"`
	ClockSync          *StateClockSync        `json:"clock_sync,omitempty"`
	AgentIdentities    []StateIdentityRef     `json:"agent_identities,omitempty"`
	Credentials        []StateCredentialRef   `json:"credentials,omitempty"`
	ConfigFingerprints []StateConfigRef       `json:"config_fingerprints,omitempty"`
	Resources          []StateResourceRef     `json:"resources,omitempty"`
	Relationships      []StateRelationshipRef `json:"relationships,omitempty"`
	Checksum           string                 `json:"checksum"`
}

// StatePlatform is the reported platform metadata retained for a node.
type StatePlatform struct {
	OS             string `json:"os"`
	OSVersion      string `json:"os_version,omitempty"`
	Kernel         string `json:"kernel,omitempty"`
	Architecture   string `json:"architecture,omitempty"`
	Virtualization string `json:"virtualization,omitempty"`
}

// StateClockSync is the reported clock trust metadata retained for a node.
type StateClockSync struct {
	Synchronized  bool    `json:"synchronized"`
	OffsetSeconds float64 `json:"offset_seconds"`
	Confidence    string  `json:"confidence,omitempty"`
}

// StateIdentityRef is a public Agent identity reference. Private key material is never included.
type StateIdentityRef struct {
	ID                   string          `json:"id"`
	DisplayName          string          `json:"display_name,omitempty"`
	KeyAlgorithm         string          `json:"key_algorithm"`
	PublicKeyFingerprint string          `json:"public_key_fingerprint"`
	Status               string          `json:"status"`
	OwningUserID         string          `json:"owning_user_id"`
	AgentVersion         string          `json:"agent_version,omitempty"`
	LastSeenAt           string          `json:"last_seen_at,omitempty"`
	RevokedAt            string          `json:"revoked_at,omitempty"`
	RevocationReason     string          `json:"revocation_reason,omitempty"`
	Capabilities         []string        `json:"capabilities,omitempty"`
	EffectiveScope       []StateScopeRef `json:"effective_scope,omitempty"`
}

// StateScopeRef is a narrowed resource scope without any secret.
type StateScopeRef struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// StateCredentialRef is a credential reference. Credential secrets are hash-only and are never
// serialised here; the reference is enough to decide what a restore has to recreate.
type StateCredentialRef struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`
	Name             string `json:"name,omitempty"`
	Status           string `json:"status"`
	ClientID         string `json:"client_id,omitempty"`
	Issuer           string `json:"issuer,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	CreatedAt        string `json:"created_at,omitempty"`
	RevokedAt        string `json:"revoked_at,omitempty"`
	RevocationReason string `json:"revocation_reason,omitempty"`
}

// StateConfigRef is one configuration fingerprint record. Payload diffs are excluded.
type StateConfigRef struct {
	Kind               string `json:"kind"`
	ResourceKey        string `json:"resource_key"`
	ResourceID         string `json:"resource_id,omitempty"`
	DisplayName        string `json:"display_name,omitempty"`
	State              string `json:"state"`
	ChangeType         string `json:"change_type,omitempty"`
	Classification     string `json:"classification,omitempty"`
	Severity           string `json:"severity,omitempty"`
	FingerprintVersion string `json:"fingerprint_version,omitempty"`
	DiffDigest         string `json:"diff_digest,omitempty"`
	FieldCount         int    `json:"field_count"`
	LastDetectedAt     string `json:"last_detected_at,omitempty"`
}

// StateResourceRef is a stable Resource Graph identity.
type StateResourceRef struct {
	ResourceID  string `json:"resource_id"`
	Kind        string `json:"kind"`
	NodeID      string `json:"node_id,omitempty"`
	NodeGroupID string `json:"node_group_id,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Visibility  string `json:"visibility,omitempty"`
}

// StateRelationshipRef is one effective typed directed edge.
type StateRelationshipRef struct {
	FromResourceID string  `json:"from_resource_id"`
	ToResourceID   string  `json:"to_resource_id"`
	Type           string  `json:"type"`
	Visibility     string  `json:"visibility"`
	Source         string  `json:"source"`
	Confidence     float64 `json:"confidence"`
	ObservedAt     string  `json:"observed_at,omitempty"`
	ConfirmedAt    string  `json:"confirmed_at,omitempty"`
}

// StateSource produces the application-state half of a batch. The production implementation reads
// the Control Plane's node, identity, credential, drift and Resource Graph projections.
type StateSource interface {
	Snapshot(ctx context.Context, batchID string, now time.Time) (StateDocument, error)
}

// Seal sorts the shards, computes each shard checksum and the aggregate content digest.
func (d *StateDocument) Seal() error {
	if d == nil {
		return errors.New("state document is required")
	}
	if d.Version == 0 {
		d.Version = StateDocumentVersion
	}
	if d.Version != StateDocumentVersion {
		return fmt.Errorf("state document version %d is not supported", d.Version)
	}
	if strings.TrimSpace(d.BatchID) == "" {
		return errors.New("state document batch id is required")
	}
	if _, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(d.CreatedAt)); err != nil {
		return fmt.Errorf("state document created_at is not a UTC instant: %w", err)
	}
	sort.SliceStable(d.Shards, func(i, j int) bool { return d.Shards[i].NodeID < d.Shards[j].NodeID })
	seen := make(map[string]struct{}, len(d.Shards))
	for index := range d.Shards {
		shard := &d.Shards[index]
		if strings.TrimSpace(shard.NodeID) == "" {
			return errors.New("state shard node id is required")
		}
		if _, ok := seen[shard.NodeID]; ok {
			return fmt.Errorf("state shard %q appears twice", shard.NodeID)
		}
		seen[shard.NodeID] = struct{}{}
		if err := checkShardRelationships(shard); err != nil {
			return err
		}
		checksum, err := shardDigest(*shard)
		if err != nil {
			return err
		}
		shard.Checksum = checksum
	}
	d.NodeShards = len(d.Shards)
	d.ContentDigest = ""
	digest, err := documentDigest(*d)
	if err != nil {
		return err
	}
	d.ContentDigest = digest
	return nil
}

// Verify checks the document against the checksums and digest it claims.
func (d StateDocument) Verify() error {
	if d.Version != StateDocumentVersion {
		return fmt.Errorf("state document version %d is not supported", d.Version)
	}
	if strings.TrimSpace(d.BatchID) == "" {
		return errors.New("state document batch id is required")
	}
	if _, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(d.CreatedAt)); err != nil {
		return fmt.Errorf("state document created_at is not a UTC instant: %w", err)
	}
	if d.NodeShards != len(d.Shards) {
		return fmt.Errorf("state document claims %d shards but has %d", d.NodeShards, len(d.Shards))
	}
	if d.ContentDigest != "" && !isLowerHex64(d.ContentDigest) {
		return errors.New("state document content digest is not a lowercase SHA-256")
	}
	for index := range d.Shards {
		shard := d.Shards[index]
		if strings.TrimSpace(shard.NodeID) == "" {
			return errors.New("state shard node id is required")
		}
		if index > 0 && d.Shards[index-1].NodeID == shard.NodeID {
			return fmt.Errorf("state shard %q appears twice", shard.NodeID)
		}
		if err := checkShardRelationships(&shard); err != nil {
			return err
		}
		expected, err := shardDigest(shard)
		if err != nil {
			return err
		}
		if shard.Checksum != expected {
			return fmt.Errorf("state shard %q checksum %q does not match the content", shard.NodeID, shard.Checksum)
		}
	}
	claimed := d.ContentDigest
	d.ContentDigest = ""
	expected, err := documentDigest(d)
	if err != nil {
		return err
	}
	if claimed != expected {
		return fmt.Errorf("state document content digest %q does not match the shards", claimed)
	}
	return nil
}

// Encode renders the canonical JSON file bytes. The returned digest is the member checksum.
func (d StateDocument) Encode() ([]byte, string, error) {
	if err := d.Verify(); err != nil {
		return nil, "", err
	}
	encoded, err := encodePrettyJSON(d)
	if err != nil {
		return nil, "", err
	}
	return encoded, fileDigestBytes(encoded), nil
}

// ReadStateDocument reads and verifies a state file.
func ReadStateDocument(path string) (StateDocument, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return StateDocument{}, "", newErrorf(domain.DRCodeStateSnapshotUnavailable,
			"read application-state file %s: %v", path, err)
	}
	digest := fileDigestBytes(data)
	document, err := decodeStateDocument(data)
	if err != nil {
		return StateDocument{}, "", err
	}
	return document, digest, nil
}

func decodeStateDocument(data []byte) (StateDocument, error) {
	var document StateDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return StateDocument{}, newErrorf(domain.DRCodeVerificationFailed,
			"decode application-state document: %v", err)
	}
	if err := document.Verify(); err != nil {
		return StateDocument{}, newErrorf(domain.DRCodeVerificationFailed, "%v", err)
	}
	return document, nil
}

func checkShardRelationships(shard *StateShard) error {
	resourceIDs := make(map[string]struct{}, len(shard.Resources))
	for _, resource := range shard.Resources {
		if strings.TrimSpace(resource.ResourceID) == "" {
			return errors.New("state resource id is required")
		}
		if _, ok := resourceIDs[resource.ResourceID]; ok {
			return fmt.Errorf("state resource %q appears twice in shard %q", resource.ResourceID, shard.NodeID)
		}
		resourceIDs[resource.ResourceID] = struct{}{}
	}
	for _, relationship := range shard.Relationships {
		if strings.TrimSpace(relationship.FromResourceID) == "" ||
			strings.TrimSpace(relationship.ToResourceID) == "" {
			return errors.New("state relationship endpoints are required")
		}
		if strings.TrimSpace(relationship.Type) == "" {
			return errors.New("state relationship type is required")
		}
		if _, ok := resourceIDs[relationship.FromResourceID]; !ok {
			return fmt.Errorf("state relationship from %q has no resource record in shard %q",
				relationship.FromResourceID, shard.NodeID)
		}
		if _, ok := resourceIDs[relationship.ToResourceID]; !ok {
			return fmt.Errorf("state relationship to %q has no resource record in shard %q",
				relationship.ToResourceID, shard.NodeID)
		}
	}
	return nil
}

func shardDigest(shard StateShard) (string, error) {
	clone := shard
	clone.Checksum = ""
	encoded, err := canonicalJSON(clone)
	if err != nil {
		return "", err
	}
	return fileDigestBytes(encoded), nil
}

func documentDigest(document StateDocument) (string, error) {
	envelope := struct {
		Version       int          `json:"version"`
		BatchID       string       `json:"batch_id"`
		CreatedAt     string       `json:"created_at"`
		SchemaVersion int64        `json:"schema_version"`
		NodeShards    int          `json:"node_shards"`
		Shards        []StateShard `json:"shards"`
	}{
		Version:       document.Version,
		BatchID:       document.BatchID,
		CreatedAt:     document.CreatedAt,
		SchemaVersion: document.SchemaVersion,
		NodeShards:    document.NodeShards,
		Shards:        append([]StateShard(nil), document.Shards...),
	}
	encoded, err := canonicalJSON(envelope)
	if err != nil {
		return "", err
	}
	return fileDigestBytes(encoded), nil
}

func canonicalJSON(value any) ([]byte, error) {
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, fmt.Errorf("encode state document: %w", err)
	}
	return bytes.TrimRight(buffer.Bytes(), "\r\n"), nil
}

func encodePrettyJSON(value any) ([]byte, error) {
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return nil, fmt.Errorf("encode state document: %w", err)
	}
	return buffer.Bytes(), nil
}

func fileDigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') {
			continue
		}
		return false
	}
	return true
}

// writeAtomic writes data to a private mode-0600 file. It is used for state documents, freeze
// markers and batch manifests so a crash cannot leave a half-written document that looks valid.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create directory for %s: %w", path, err)
	}
	temp, err := os.CreateTemp(directory, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", path, err)
	}
	tempName := temp.Name()
	defer func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}()
	if err := temp.Chmod(mode); err != nil {
		return fmt.Errorf("protect %s: %w", path, err)
	}
	if _, err := temp.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tempName, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// StatePath names the application-state file in a batch directory.
func StatePath(batchDir string) string {
	return filepath.Join(batchDir, "application-state.json")
}

// DatabasePath names the verified SQLite snapshot in a batch directory. The name keeps the Issue
// #28 prefix so the existing Restic adapter and the pruning rules can identify it.
func DatabasePath(batchDir, batchID string) string {
	return filepath.Join(batchDir, "fleetops-backup-"+batchID+".sqlite")
}

// ensureFileRegular checks the file exists, is a regular non-symlink file and has the expected
// digest and size. A missing or altered file is a snapshot-availability problem, not a warning.
func ensureFileRegular(path, expectedDigest string, expectedSize int64, unavailableCode string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return newErrorf(unavailableCode, "%s is not readable: %v", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return newErrorf(unavailableCode, "%s is a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return newErrorf(unavailableCode, "%s is not a regular file", path)
	}
	if expectedSize > 0 && info.Size() != expectedSize {
		return newErrorf(domain.DRCodeVerificationFailed, "%s size %d does not match %d",
			path, info.Size(), expectedSize)
	}
	if expectedDigest != "" {
		digest, digestErr := fileDigestPath(path)
		if digestErr != nil {
			return newErrorf(unavailableCode, "digest %s: %v", path, digestErr)
		}
		if digest != expectedDigest {
			return newErrorf(domain.DRCodeVerificationFailed, "%s checksum %s does not match %s",
				path, digest, expectedDigest)
		}
	}
	return nil
}

func fileDigestPath(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("digest %s: %w", path, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}
