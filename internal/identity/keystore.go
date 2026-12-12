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

// keyFileMode is the only acceptable permission for a private key file.
const keyFileMode os.FileMode = 0o600

// keyFileVersion is the current on-disk key document version.
const keyFileVersion = 1

// ErrKeyMissing reports that no local key exists yet.
var ErrKeyMissing = errors.New("agent identity key does not exist")

// keyFile is the on-disk form of a local identity key.
//
// Only the seed, the public key and the fingerprint are stored. The algorithm and
// version are explicit so a future #30 migration can recognise an older document
// instead of guessing from field shape.
type keyFile struct {
	Version     int    `json:"version"`
	Algorithm   string `json:"algorithm"`
	Seed        string `json:"seed"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	CreatedAt   string `json:"created_at"`
}

// FileStore keeps the Agent private key in a 0600 file inside the data directory.
//
// It never lives in the Agent SQLite database: docs/AGENT-RUNTIME.md reserves key
// ownership for #30, and keeping it in a separate file makes the future migration a
// file-format change rather than a database migration. The parent directory is the
// existing 0700 Agent data directory.
type FileStore struct {
	Directory string
}

// NewFileStore returns a key store rooted at directory.
func NewFileStore(directory string) FileStore {
	return FileStore{Directory: directory}
}

// Load reads the existing key without creating one.
func (s FileStore) Load() (KeyPair, error) {
	path := s.Path()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return KeyPair{}, ErrKeyMissing
	}
	if err != nil {
		return KeyPair{}, fmt.Errorf("inspect agent identity key: %w", err)
	}
	if info.Mode().IsRegular() == false {
		return KeyPair{}, fmt.Errorf("agent identity key %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return KeyPair{}, fmt.Errorf("agent identity key %s is accessible by group or others; expected 0600", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return KeyPair{}, fmt.Errorf("open agent identity key: %w", err)
	}
	defer func() { _ = file.Close() }()
	// A key document is tiny; a larger file is not one this build wrote.
	raw, err := io.ReadAll(io.LimitReader(file, 16*1024))
	if err != nil {
		return KeyPair{}, fmt.Errorf("read agent identity key: %w", err)
	}
	return parseKeyFile(raw)
}

// LoadOrCreate returns the existing key or creates one atomically.
//
// An existing key is never overwritten. A second concurrent enrollment therefore
// reuses the first process's key, which is what makes a retry idempotent instead of
// minting a second identity.
func (s FileStore) LoadOrCreate() (KeyPair, bool, error) {
	if pair, err := s.Load(); err == nil {
		return pair, false, nil
	} else if !errors.Is(err, ErrKeyMissing) {
		return KeyPair{}, false, err
	}

	created, err := (MLDSA65Provider{}).Generate()
	if err != nil {
		return KeyPair{}, false, err
	}
	document, err := encodeKeyFile(created)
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
	pair, err := s.Load()
	if err != nil {
		return KeyPair{}, false, fmt.Errorf("load identity key created concurrently: %w", err)
	}
	return pair, false, nil
}

// Path is the key file path.
func (s FileStore) Path() string {
	return filepath.Join(s.Directory, KeyFileName)
}

// createExclusive writes the document only when the path does not exist.
//
// O_EXCL is the concurrency guard. The file is created with 0600 in one open, so there
// is no window in which a readable private key exists. A partial write is removed on
// failure; a caller that observes it cannot mistake a truncated document for a key.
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

func encodeKeyFile(pair KeyPair) ([]byte, error) {
	created := time.Now().UTC().Format(time.RFC3339Nano)
	document := keyFile{
		Version:     keyFileVersion,
		Algorithm:   string(pair.Algorithm),
		Seed:        base64.RawURLEncoding.EncodeToString(pair.Seed()),
		PublicKey:   base64.RawURLEncoding.EncodeToString(pair.PublicKey),
		Fingerprint: pair.Fingerprint,
		CreatedAt:   created,
	}
	raw, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode agent identity key: %w", err)
	}
	return append(raw, '\n'), nil
}

func parseKeyFile(raw []byte) (KeyPair, error) {
	var document keyFile
	if err := json.Unmarshal(raw, &document); err != nil {
		return KeyPair{}, fmt.Errorf("parse agent identity key: %w", err)
	}
	if document.Version != keyFileVersion {
		return KeyPair{}, fmt.Errorf("agent identity key version %d is not supported", document.Version)
	}
	if contract.AgentKeyAlgorithm(document.Algorithm) != AlgorithmMLDSA65 {
		return KeyPair{}, fmt.Errorf("agent identity key algorithm %q is not supported", document.Algorithm)
	}
	seed, err := base64.RawURLEncoding.DecodeString(document.Seed)
	if err != nil {
		return KeyPair{}, fmt.Errorf("agent identity key seed is not base64url: %w", err)
	}
	pair, err := (MLDSA65Provider{}).FromSeed(seed)
	if err != nil {
		return KeyPair{}, err
	}
	encodedPublic, err := base64.RawURLEncoding.DecodeString(document.PublicKey)
	if err != nil {
		return KeyPair{}, fmt.Errorf("agent identity public key is not base64url: %w", err)
	}
	if string(encodedPublic) != string(pair.PublicKey) {
		return KeyPair{}, errors.New("agent identity key file public key does not match its seed")
	}
	if document.Fingerprint != pair.Fingerprint {
		return KeyPair{}, errors.New("agent identity key file fingerprint does not match its seed")
	}
	return pair, nil
}

// randomNonce returns a base64url nonce for a signed authorization.
func randomNonce() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read nonce randomness: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
