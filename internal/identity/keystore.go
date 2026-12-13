package identity

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// KeyFileName is the private key file inside the Agent data directory.
const KeyFileName = "agent-identity.key"

// AuditKeyFileName is the isolated checkpoint-signing key file. It is deliberately not the
// Agent identity key: a compromised Agent key must not be able to forge audit checkpoints.
const AuditKeyFileName = "audit-checkpoint.key"

// keyFileMode is the only acceptable permission for a private key file.
const keyFileMode os.FileMode = 0o600

// Key file versions.
//
// Version 1 is the single-key file written by Issue #9. Version 2 adds a rotation history and
// a pending key so a rotation is crash-safe: the old active key stays active until the Control
// Plane accepts the new public key, and a pending rotation is retried after a restart.
const (
	keyFileVersion       = 2
	legacyKeyFileVersion = 1
)

// DefaultKeyOverlap is the short period during which a superseded key may still verify a
// signature after a rotation. It is deliberately minutes, not days: revocation is immediate,
// and overlap exists only to cover in-flight requests.
const DefaultKeyOverlap = 5 * time.Minute

// MaxKeyOverlap bounds a caller-supplied overlap window.
const MaxKeyOverlap = 15 * time.Minute

// ErrKeyMissing reports that no local key exists yet.
var ErrKeyMissing = errors.New("agent identity key does not exist")

// StoredKey is one local key plus the times that bound its use.
type StoredKey struct {
	Key          KeyPair
	CreatedAt    time.Time
	SupersededAt *time.Time
	OverlapUntil *time.Time
}

// PendingKey is a locally generated key that the Control Plane has not accepted yet.
type PendingKey struct {
	Key            KeyPair
	CreatedAt      time.Time
	RequestedAt    time.Time
	OverlapUntil   time.Time
	IdempotencyKey string
}

// KeyRing is the local active key, its superseded predecessors and an optional pending key.
type KeyRing struct {
	Active   StoredKey
	Previous []StoredKey
	Pending  *PendingKey
}

// Rotation is a prepared key rotation. It is committed only after the Control Plane returns
// the accepted overlap deadline.
type Rotation struct {
	Old            KeyPair
	New            KeyPair
	RequestedAt    time.Time
	OverlapUntil   time.Time
	IdempotencyKey string
}

// FileStore keeps the Agent private keys in a 0600 file inside the data directory.
//
// It never lives in the Agent SQLite database: docs/AGENT-RUNTIME.md reserves key ownership for
// #30, and keeping it in a separate file makes a database copy insufficient to impersonate an
// Agent.
type FileStore struct {
	Directory string
	// FileName overrides the default Agent identity file name. It exists so audit
	// checkpoint keys can be stored under a separate 0600 file without a second key
	// format or a second primitive.
	FileName string
}

// NewFileStore returns a key store rooted at directory.
func NewFileStore(directory string) FileStore {
	return FileStore{Directory: directory}
}

// NewNamedFileStore returns a key store that uses fileName inside directory.
func NewNamedFileStore(directory, fileName string) FileStore {
	return FileStore{Directory: directory, FileName: fileName}
}

// Load reads the active key without creating one.
func (s FileStore) Load() (KeyPair, error) {
	ring, err := s.LoadRing()
	if err != nil {
		return KeyPair{}, err
	}
	return ring.Active.Key, nil
}

// LoadRing reads the active key, its superseded history and any pending rotation.
//
// A pending key is intentionally not active. Activating it before the Control Plane accepted
// its public key would make the Agent sign with a key the server does not know.
func (s FileStore) LoadRing() (KeyRing, error) {
	path := s.Path()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return KeyRing{}, ErrKeyMissing
	}
	if err != nil {
		return KeyRing{}, fmt.Errorf("inspect agent identity key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return KeyRing{}, fmt.Errorf("agent identity key %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return KeyRing{}, fmt.Errorf("agent identity key %s is accessible by group or others; expected 0600", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return KeyRing{}, fmt.Errorf("open agent identity key: %w", err)
	}
	defer func() { _ = file.Close() }()
	// A key document is small; a history with several keys is still far below this bound.
	raw, err := io.ReadAll(io.LimitReader(file, 64*1024))
	if err != nil {
		return KeyRing{}, fmt.Errorf("read agent identity key: %w", err)
	}
	return parseKeyRing(raw)
}

// LoadOrCreate returns the existing active key or creates one atomically.
//
// An existing key is never overwritten. A second concurrent enrollment therefore reuses the
// first process's key, which is what makes a retry idempotent instead of minting a second
// identity.
func (s FileStore) LoadOrCreate() (KeyPair, bool, error) {
	if ring, err := s.LoadRing(); err == nil {
		return ring.Active.Key, false, nil
	} else if !errors.Is(err, ErrKeyMissing) {
		return KeyPair{}, false, err
	}

	created, err := (MLDSA65Provider{}).Generate()
	if err != nil {
		return KeyPair{}, false, err
	}
	document, err := encodeKeyRing(KeyRing{Active: StoredKey{
		Key:       created,
		CreatedAt: time.Now().UTC(),
	}})
	if err != nil {
		return KeyPair{}, false, err
	}
	written, err := s.createExclusive(document)
	if err != nil {
		return KeyPair{}, false, err
	}
	if written {
		return created, true, nil
	}
	// Another process won the create race. Reuse its key rather than replacing it.
	ring, err := s.LoadRing()
	if err != nil {
		return KeyPair{}, false, fmt.Errorf("load identity key created concurrently: %w", err)
	}
	return ring.Active.Key, false, nil
}

// BeginRotation generates and durably stores a pending key without activating it.
//
// The previous active key remains the signing key until CommitRotation. A process crash after
// this call leaves a pending key that a later StartRotation call returns again, so the same
// public key and idempotency key are submitted instead of minting an unbounded series of keys.
func (s FileStore) BeginRotation(now time.Time, overlap time.Duration) (Rotation, error) {
	if overlap <= 0 || overlap > MaxKeyOverlap {
		return Rotation{}, fmt.Errorf("key overlap must be between 0 and %v", MaxKeyOverlap)
	}
	ring, err := s.LoadRing()
	if err != nil {
		return Rotation{}, err
	}
	if ring.Pending != nil {
		return rotationFromPending(ring), nil
	}
	pair, err := (MLDSA65Provider{}).Generate()
	if err != nil {
		return Rotation{}, err
	}
	idempotencyKey, err := randomNonce()
	if err != nil {
		return Rotation{}, err
	}
	now = now.UTC()
	pending := PendingKey{
		Key:            pair,
		CreatedAt:      now,
		RequestedAt:    now,
		OverlapUntil:   now.Add(overlap),
		IdempotencyKey: idempotencyKey,
	}
	ring.Pending = &pending
	document, err := encodeKeyRing(ring)
	if err != nil {
		return Rotation{}, err
	}
	if err := s.replace(document); err != nil {
		return Rotation{}, err
	}
	return rotationFromPending(ring), nil
}

// PendingRotation returns the prepared rotation, if one exists.
func (s FileStore) PendingRotation() (Rotation, bool, error) {
	ring, err := s.LoadRing()
	if err != nil {
		return Rotation{}, false, err
	}
	if ring.Pending == nil {
		return Rotation{}, false, nil
	}
	return rotationFromPending(ring), true, nil
}

// CommitRotation activates the pending key and moves the old active key into the overlap
// history. The server's overlap deadline wins over the locally estimated one.
func (s FileStore) CommitRotation(rotation Rotation, serverOverlapUntil, now time.Time) error {
	ring, err := s.LoadRing()
	if err != nil {
		return err
	}
	if ring.Pending == nil {
		if ring.Active.Key.Fingerprint == rotation.New.Fingerprint {
			return nil
		}
		return errors.New("no pending key rotation to commit")
	}
	if ring.Pending.Key.Fingerprint != rotation.New.Fingerprint {
		return errors.New("the pending key does not match the rotation")
	}
	if ring.Active.Key.Fingerprint != rotation.Old.Fingerprint {
		return errors.New("the active key changed while the rotation was in flight")
	}
	now = now.UTC()
	if serverOverlapUntil.IsZero() {
		serverOverlapUntil = ring.Pending.OverlapUntil
	}
	serverOverlapUntil = serverOverlapUntil.UTC()
	if !serverOverlapUntil.After(now) {
		return errors.New("the server returned an overlap deadline that has already passed")
	}

	supersededAt := now
	old := ring.Active
	old.SupersededAt = &supersededAt
	old.OverlapUntil = &serverOverlapUntil
	previous := append(append([]StoredKey(nil), ring.Previous...), old)
	retained := previous[:0]
	for _, key := range previous {
		// Expired predecessors add no verification value and are removed on the next write.
		if key.OverlapUntil != nil && key.OverlapUntil.After(now) {
			retained = append(retained, key)
		}
	}
	ring.Previous = retained
	ring.Active = StoredKey{
		Key:       ring.Pending.Key,
		CreatedAt: ring.Pending.CreatedAt,
	}
	ring.Pending = nil
	document, err := encodeKeyRing(ring)
	if err != nil {
		return err
	}
	return s.replace(document)
}

// AbortRotation discards a pending key. It is used only when the Agent must not retry, never
// after a successful Control Plane acceptance.
func (s FileStore) AbortRotation() error {
	ring, err := s.LoadRing()
	if err != nil {
		return err
	}
	if ring.Pending == nil {
		return nil
	}
	ring.Pending = nil
	document, err := encodeKeyRing(ring)
	if err != nil {
		return err
	}
	return s.replace(document)
}

// Path is the key file path.
func (s FileStore) Path() string {
	fileName := s.FileName
	if fileName == "" {
		fileName = KeyFileName
	}
	return filepath.Join(s.Directory, fileName)
}

// createExclusive writes the document only when the path does not exist.
//
// O_EXCL is the concurrency guard. The file is created with 0600 in one open, so there is no
// window in which a readable private key exists. A partial write is removed on failure; a
// caller that observes it cannot mistake a truncated document for a key.
func (s FileStore) createExclusive(document []byte) (bool, error) {
	if s.Directory == "" {
		return false, errors.New("agent data directory is required")
	}
	if err := os.MkdirAll(s.Directory, 0o700); err != nil {
		return false, fmt.Errorf("create agent data directory: %w", err)
	}
	path := s.Path()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, keyFileMode)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("create agent identity key: %w", err)
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(document); err != nil {
		return false, fmt.Errorf("write agent identity key: %w", err)
	}
	if err := file.Sync(); err != nil {
		return false, fmt.Errorf("flush agent identity key: %w", err)
	}
	if err := file.Close(); err != nil {
		return false, fmt.Errorf("close agent identity key: %w", err)
	}
	if err := os.Chmod(path, keyFileMode); err != nil {
		return false, fmt.Errorf("restrict agent identity key permissions: %w", err)
	}
	remove = false
	return true, nil
}

// replace writes a new key document atomically.
//
// A temp file, an fsync and a rename keep a crash from leaving a half-written key file. The
// temp file is created with 0600 and is removed on every failure path.
func (s FileStore) replace(document []byte) error {
	if s.Directory == "" {
		return errors.New("agent data directory is required")
	}
	if err := os.MkdirAll(s.Directory, 0o700); err != nil {
		return fmt.Errorf("create agent data directory: %w", err)
	}
	temp, err := os.CreateTemp(s.Directory, ".agent-identity-*.tmp")
	if err != nil {
		return fmt.Errorf("create agent identity key temp file: %w", err)
	}
	tempPath := temp.Name()
	remove := true
	defer func() {
		_ = temp.Close()
		if remove {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(keyFileMode); err != nil {
		return fmt.Errorf("restrict agent identity key temp file: %w", err)
	}
	if _, err := temp.Write(document); err != nil {
		return fmt.Errorf("write agent identity key: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("flush agent identity key: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close agent identity key: %w", err)
	}
	if err := os.Rename(tempPath, s.Path()); err != nil {
		return fmt.Errorf("replace agent identity key: %w", err)
	}
	remove = false
	return nil
}

func rotationFromPending(ring KeyRing) Rotation {
	return Rotation{
		Old:            ring.Active.Key,
		New:            ring.Pending.Key,
		RequestedAt:    ring.Pending.RequestedAt,
		OverlapUntil:   ring.Pending.OverlapUntil,
		IdempotencyKey: ring.Pending.IdempotencyKey,
	}
}

// ---------------------------------------------------------------------------
// On-disk encoding
// ---------------------------------------------------------------------------

type keyFileEntry struct {
	Seed         string `json:"seed"`
	PublicKey    string `json:"public_key"`
	Fingerprint  string `json:"fingerprint"`
	CreatedAt    string `json:"created_at"`
	SupersededAt string `json:"superseded_at,omitempty"`
	OverlapUntil string `json:"overlap_until,omitempty"`
}

type keyFilePending struct {
	Seed           string `json:"seed"`
	PublicKey      string `json:"public_key"`
	Fingerprint    string `json:"fingerprint"`
	CreatedAt      string `json:"created_at"`
	RequestedAt    string `json:"requested_at"`
	OverlapUntil   string `json:"overlap_until"`
	IdempotencyKey string `json:"idempotency_key"`
}

type keyFileV2 struct {
	Version  int             `json:"version"`
	Active   keyFileEntry    `json:"active"`
	Previous []keyFileEntry  `json:"previous,omitempty"`
	Pending  *keyFilePending `json:"pending,omitempty"`
}

// legacyKeyFile is the single-key document written by Issue #9.
type legacyKeyFile struct {
	Version     int    `json:"version"`
	Algorithm   string `json:"algorithm"`
	Seed        string `json:"seed"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	CreatedAt   string `json:"created_at"`
}

func encodeKeyRing(ring KeyRing) ([]byte, error) {
	document := keyFileV2{
		Version: keyFileVersion,
		Active:  encodeKeyEntry(ring.Active),
	}
	for _, key := range ring.Previous {
		document.Previous = append(document.Previous, encodeKeyEntry(key))
	}
	if ring.Pending != nil {
		document.Pending = &keyFilePending{
			Seed:           base64.RawURLEncoding.EncodeToString(ring.Pending.Key.Seed()),
			PublicKey:      base64.RawURLEncoding.EncodeToString(ring.Pending.Key.PublicKey),
			Fingerprint:    ring.Pending.Key.Fingerprint,
			CreatedAt:      formatKeyTime(ring.Pending.CreatedAt),
			RequestedAt:    formatKeyTime(ring.Pending.RequestedAt),
			OverlapUntil:   formatKeyTime(ring.Pending.OverlapUntil),
			IdempotencyKey: ring.Pending.IdempotencyKey,
		}
	}
	raw, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode agent identity key: %w", err)
	}
	return append(raw, '\n'), nil
}

func encodeKeyEntry(key StoredKey) keyFileEntry {
	entry := keyFileEntry{
		Seed:        base64.RawURLEncoding.EncodeToString(key.Key.Seed()),
		PublicKey:   base64.RawURLEncoding.EncodeToString(key.Key.PublicKey),
		Fingerprint: key.Key.Fingerprint,
		CreatedAt:   formatKeyTime(key.CreatedAt),
	}
	if key.SupersededAt != nil {
		entry.SupersededAt = formatKeyTime(*key.SupersededAt)
	}
	if key.OverlapUntil != nil {
		entry.OverlapUntil = formatKeyTime(*key.OverlapUntil)
	}
	return entry
}

func parseKeyRing(raw []byte) (KeyRing, error) {
	var header struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return KeyRing{}, fmt.Errorf("parse agent identity key: %w", err)
	}
	switch header.Version {
	case legacyKeyFileVersion:
		return parseLegacyKeyFile(raw)
	case keyFileVersion:
		return parseKeyFileV2(raw)
	default:
		return KeyRing{}, fmt.Errorf("agent identity key version %d is not supported", header.Version)
	}
}

func parseKeyFileV2(raw []byte) (KeyRing, error) {
	var document keyFileV2
	if err := json.Unmarshal(raw, &document); err != nil {
		return KeyRing{}, fmt.Errorf("parse agent identity key: %w", err)
	}
	active, err := decodeKeyEntry(document.Active)
	if err != nil {
		return KeyRing{}, err
	}
	ring := KeyRing{Active: active}
	seen := map[string]bool{active.Key.Fingerprint: true}
	for _, entry := range document.Previous {
		key, decodeErr := decodeKeyEntry(entry)
		if decodeErr != nil {
			return KeyRing{}, decodeErr
		}
		if seen[key.Key.Fingerprint] {
			return KeyRing{}, errors.New("agent identity key file repeats a fingerprint")
		}
		seen[key.Key.Fingerprint] = true
		if key.SupersededAt == nil || key.OverlapUntil == nil {
			return KeyRing{}, errors.New("a superseded agent key requires superseded_at and overlap_until")
		}
		if !key.OverlapUntil.After(*key.SupersededAt) {
			return KeyRing{}, errors.New("a superseded key overlap must end after superseded_at")
		}
		ring.Previous = append(ring.Previous, key)
	}
	if document.Pending != nil {
		pending, decodeErr := decodePendingKey(*document.Pending)
		if decodeErr != nil {
			return KeyRing{}, decodeErr
		}
		if seen[pending.Key.Fingerprint] {
			return KeyRing{}, errors.New("the pending agent key repeats an existing fingerprint")
		}
		ring.Pending = &pending
	}
	return ring, nil
}

func parseLegacyKeyFile(raw []byte) (KeyRing, error) {
	var document legacyKeyFile
	if err := json.Unmarshal(raw, &document); err != nil {
		return KeyRing{}, fmt.Errorf("parse agent identity key: %w", err)
	}
	if contract.AgentKeyAlgorithm(document.Algorithm) != AlgorithmMLDSA65 {
		return KeyRing{}, fmt.Errorf("agent identity key algorithm %q is not supported", document.Algorithm)
	}
	pair, createdAt, err := decodeSeedAndPublicKey(document.Seed, document.PublicKey, document.Fingerprint, document.CreatedAt)
	if err != nil {
		return KeyRing{}, err
	}
	return KeyRing{Active: StoredKey{Key: pair, CreatedAt: createdAt}}, nil
}

func decodeKeyEntry(entry keyFileEntry) (StoredKey, error) {
	pair, createdAt, err := decodeSeedAndPublicKey(entry.Seed, entry.PublicKey, entry.Fingerprint, entry.CreatedAt)
	if err != nil {
		return StoredKey{}, err
	}
	key := StoredKey{Key: pair, CreatedAt: createdAt}
	if entry.SupersededAt != "" {
		instant, parseErr := parseKeyTime(entry.SupersededAt)
		if parseErr != nil {
			return StoredKey{}, parseErr
		}
		key.SupersededAt = &instant
	}
	if entry.OverlapUntil != "" {
		instant, parseErr := parseKeyTime(entry.OverlapUntil)
		if parseErr != nil {
			return StoredKey{}, parseErr
		}
		key.OverlapUntil = &instant
	}
	return key, nil
}

func decodePendingKey(entry keyFilePending) (PendingKey, error) {
	pair, createdAt, err := decodeSeedAndPublicKey(entry.Seed, entry.PublicKey, entry.Fingerprint, entry.CreatedAt)
	if err != nil {
		return PendingKey{}, err
	}
	requestedAt, err := parseKeyTime(entry.RequestedAt)
	if err != nil {
		return PendingKey{}, err
	}
	overlapUntil, err := parseKeyTime(entry.OverlapUntil)
	if err != nil {
		return PendingKey{}, err
	}
	if entry.IdempotencyKey == "" || len(entry.IdempotencyKey) > 128 {
		return PendingKey{}, errors.New("a pending agent key requires its idempotency key")
	}
	return PendingKey{
		Key:            pair,
		CreatedAt:      createdAt,
		RequestedAt:    requestedAt,
		OverlapUntil:   overlapUntil,
		IdempotencyKey: entry.IdempotencyKey,
	}, nil
}

func decodeSeedAndPublicKey(seedValue, publicValue, fingerprint, createdAtValue string) (KeyPair, time.Time, error) {
	seed, err := base64.RawURLEncoding.DecodeString(seedValue)
	if err != nil {
		return KeyPair{}, time.Time{}, fmt.Errorf("agent identity key seed is not base64url: %w", err)
	}
	pair, err := (MLDSA65Provider{}).FromSeed(seed)
	if err != nil {
		return KeyPair{}, time.Time{}, err
	}
	encodedPublic, err := base64.RawURLEncoding.DecodeString(publicValue)
	if err != nil {
		return KeyPair{}, time.Time{}, fmt.Errorf("agent identity public key is not base64url: %w", err)
	}
	if string(encodedPublic) != string(pair.PublicKey) {
		return KeyPair{}, time.Time{}, errors.New("agent identity key file public key does not match its seed")
	}
	if fingerprint != pair.Fingerprint {
		return KeyPair{}, time.Time{}, errors.New("agent identity key file fingerprint does not match its seed")
	}
	createdAt, err := parseKeyTime(createdAtValue)
	if err != nil {
		return KeyPair{}, time.Time{}, err
	}
	if createdAt.IsZero() {
		return KeyPair{}, time.Time{}, errors.New("agent identity key created_at is required")
	}
	return pair, createdAt, nil
}

func formatKeyTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func parseKeyTime(raw string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse agent identity key instant: %w", err)
	}
	return parsed.UTC(), nil
}

// randomNonce returns a base64url nonce for a signed authorization or an idempotency key.
func randomNonce() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read nonce randomness: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
