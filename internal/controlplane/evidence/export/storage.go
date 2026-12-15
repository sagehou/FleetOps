package export

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Errors returned by the private artifact store.
var (
	// ErrArtifactIntegrity reports a file whose bytes do not match the recorded digest.
	ErrArtifactIntegrity = errors.New("export artifact failed its SHA-256 check")
	// ErrArtifactTooLarge reports a package above the configured ceiling.
	ErrArtifactTooLarge = errors.New("export artifact exceeds the size limit")
	// ErrStorageFull reports a filesystem with too little free space.
	ErrStorageFull = errors.New("export storage is out of space")
	// ErrUnsafeStorage reports a directory or name that is not private and canonical.
	ErrUnsafeStorage = errors.New("export storage path is unsafe")
	// ErrStagingMissing reports a job whose staged input is gone.
	ErrStagingMissing = errors.New("export staging input is missing")
)

// exportIDPattern is the only accepted Export ID shape. Every storage name is derived from it, so
// a caller-provided path can never reach the filesystem.
var exportIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// artifactSuffix is the one package suffix this build writes.
const artifactSuffix = ".zip"

// stagingManifestVersion is the private staging document version.
const stagingManifestVersion = 1

// artifactStorage is the private temporary directory.
//
// The root and both children are 0700. Every file is written with 0600. Names are generated from
// the Export ID or a fixed prefix plus an index; no user-supplied string is ever joined into a
// path. Writes go to a temporary file in the same directory, are hashed, synced and renamed, so a
// partially written package is never visible as a complete artifact.
type artifactStorage struct {
	root      string
	artifacts string
	staging   string
	maxBytes  int64
}

// newArtifactStorage prepares and verifies the private directory layout.
func newArtifactStorage(root string, maxBytes int64) (*artifactStorage, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("export: storage directory is empty")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("export: resolve storage directory: %w", err)
	}
	if err := ensurePrivateDir(absolute); err != nil {
		return nil, err
	}
	artifacts := filepath.Join(absolute, "artifacts")
	staging := filepath.Join(absolute, "staging")
	if err := ensurePrivateDir(artifacts); err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(staging); err != nil {
		return nil, err
	}
	return &artifactStorage{
		root:      absolute,
		artifacts: artifacts,
		staging:   staging,
		maxBytes:  maxBytes,
	}, nil
}

// ensurePrivateDir creates or verifies one directory with mode 0700.
func ensurePrivateDir(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("export: create private directory: %w", err)
		}
		info, err = os.Lstat(path)
		if err != nil {
			return fmt.Errorf("export: stat private directory: %w", err)
		}
	case err != nil:
		return fmt.Errorf("export: stat private directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeStorage, path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		// A dedicated storage directory is owned by the Control Plane account. Tightening a
		// pre-created directory is safer than refusing to start after an operator's umask.
		if err := os.Chmod(path, 0o700); err != nil {
			return fmt.Errorf("export: protect private directory: %w", err)
		}
	}
	return nil
}

// Stage writes one request's collection-pass output into a new private staging directory.
func (s *artifactStorage) Stage(exportID string, snapshotID domain.EvidenceSnapshotID,
	format domain.ExportFormat, profile domain.RedactionProfile, allowUnscanned bool,
	pass domain.RedactionPass, documents []domain.EvidenceDocument,
	attachments []stagedAttachmentInput, now domain.Timestamp) (string, error) {
	if err := validateExportID(exportID); err != nil {
		return "", err
	}
	dir := filepath.Join(s.staging, exportID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("%w: staging for %s already exists", ErrUnsafeStorage, exportID)
		}
		return "", fmt.Errorf("export: create staging directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(dir)
		}
	}()
	manifest := stagingManifest{
		Version:        stagingManifestVersion,
		ExportID:       exportID,
		SnapshotID:     snapshotID,
		Format:         format,
		Profile:        profile,
		AllowUnscanned: allowUnscanned,
		CollectionPass: pass,
		Documents:      make([]stagingFile, 0, len(documents)),
		Attachments:    make([]stagingFile, 0, len(attachments)),
		CreatedAt:      now,
	}
	for index, document := range documents {
		name := fmt.Sprintf("d-%04d.bin", index+1)
		if err := writeStagedFile(dir, name, document.Content); err != nil {
			return "", err
		}
		manifest.Documents = append(manifest.Documents, stagingFile{
			Name:      document.Name,
			File:      name,
			SizeBytes: int64(len(document.Content)),
			SHA256:    digestBytes(document.Content),
			Metadata:  document.Metadata,
		})
	}
	for index, attachment := range attachments {
		name := fmt.Sprintf("a-%04d.bin", index+1)
		if err := writeStagedFile(dir, name, attachment.Content); err != nil {
			return "", err
		}
		manifest.Attachments = append(manifest.Attachments, stagingFile{
			Name:         attachment.Path,
			File:         name,
			SizeBytes:    int64(len(attachment.Content)),
			SHA256:       digestBytes(attachment.Content),
			DeclaredType: attachment.DeclaredType,
			Metadata:     domain.AttachmentMetadata{Name: attachment.Path, SizeBytes: int64(len(attachment.Content))},
		})
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("export: encode staging manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := writeStagedFile(dir, "request.json", encoded); err != nil {
		return "", err
	}
	if err := syncDir(dir); err != nil {
		return "", err
	}
	cleanup = false
	return exportID, nil
}

// stagedAttachmentInput is one attachment written to staging.
type stagedAttachmentInput struct {
	Path         string
	DeclaredType string
	Content      []byte
}

// stagingManifest is the private request document.
type stagingManifest struct {
	Version        int                     `json:"version"`
	ExportID       string                  `json:"export_id"`
	SnapshotID     string                  `json:"snapshot_id"`
	Format         domain.ExportFormat     `json:"format"`
	Profile        domain.RedactionProfile `json:"profile"`
	AllowUnscanned bool                    `json:"allow_unscanned"`
	CollectionPass domain.RedactionPass    `json:"collection_pass"`
	Documents      []stagingFile           `json:"documents"`
	Attachments    []stagingFile           `json:"attachments"`
	CreatedAt      domain.Timestamp        `json:"created_at"`
}

// stagingFile is one staged file's metadata.
type stagingFile struct {
	Name         string                    `json:"name"`
	File         string                    `json:"file"`
	SizeBytes    int64                     `json:"size_bytes"`
	SHA256       string                    `json:"sha256"`
	DeclaredType string                    `json:"declared_type,omitempty"`
	Metadata     domain.AttachmentMetadata `json:"metadata"`
}

// stagingInput is a verified staged request.
type stagingInput struct {
	ExportID       string
	SnapshotID     domain.EvidenceSnapshotID
	Format         domain.ExportFormat
	Profile        domain.RedactionProfile
	AllowUnscanned bool
	CollectionPass domain.RedactionPass
	Documents      []domain.EvidenceDocument
	Attachments    []appAttachment
}

// appAttachment is a staged attachment with its bytes.
type appAttachment struct {
	Path         string
	DeclaredType string
	Content      []byte
}

// LoadStaging reads and verifies one staging directory.
func (s *artifactStorage) LoadStaging(exportID string) (stagingInput, error) {
	if err := validateExportID(exportID); err != nil {
		return stagingInput{}, err
	}
	dir := filepath.Join(s.staging, exportID)
	encoded, err := os.ReadFile(filepath.Join(dir, "request.json"))
	if errors.Is(err, os.ErrNotExist) {
		return stagingInput{}, ErrStagingMissing
	}
	if err != nil {
		return stagingInput{}, fmt.Errorf("export: read staging manifest: %w", err)
	}
	var manifest stagingManifest
	if err := json.Unmarshal(encoded, &manifest); err != nil {
		return stagingInput{}, fmt.Errorf("export: decode staging manifest: %w", err)
	}
	if manifest.Version != stagingManifestVersion || manifest.ExportID != exportID {
		return stagingInput{}, fmt.Errorf("%w: staging manifest does not describe %s",
			ErrUnsafeStorage, exportID)
	}
	result := stagingInput{
		ExportID:       manifest.ExportID,
		SnapshotID:     manifest.SnapshotID,
		Format:         manifest.Format,
		Profile:        manifest.Profile,
		AllowUnscanned: manifest.AllowUnscanned,
		CollectionPass: manifest.CollectionPass,
		Documents:      make([]domain.EvidenceDocument, 0, len(manifest.Documents)),
		Attachments:    make([]appAttachment, 0, len(manifest.Attachments)),
	}
	for _, file := range manifest.Documents {
		content, err := readStagedFile(dir, file.File, s.maxBytes)
		if err != nil {
			return stagingInput{}, err
		}
		if int64(len(content)) != file.SizeBytes || digestBytes(content) != file.SHA256 {
			return stagingInput{}, fmt.Errorf("%w: staged document %q changed", ErrArtifactIntegrity, file.Name)
		}
		result.Documents = append(result.Documents, domain.EvidenceDocument{
			Name: file.Name, Content: content, Metadata: file.Metadata,
		})
	}
	for _, file := range manifest.Attachments {
		content, err := readStagedFile(dir, file.File, s.maxBytes)
		if err != nil {
			return stagingInput{}, err
		}
		if int64(len(content)) != file.SizeBytes || digestBytes(content) != file.SHA256 {
			return stagingInput{}, fmt.Errorf("%w: staged attachment %q changed", ErrArtifactIntegrity, file.Name)
		}
		result.Attachments = append(result.Attachments, appAttachment{
			Path: file.Name, DeclaredType: file.DeclaredType, Content: content,
		})
	}
	return result, nil
}

// DeleteStaging removes one staging directory. A missing directory is not an error.
func (s *artifactStorage) DeleteStaging(exportID string) error {
	if err := validateExportID(exportID); err != nil {
		return err
	}
	dir := filepath.Join(s.staging, exportID)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("export: remove staging directory: %w", err)
	}
	return syncDir(s.staging)
}

// WriteArtifact writes one verified package atomically.
func (s *artifactStorage) WriteArtifact(exportID string, content []byte,
	expectedSHA string) (string, error) {
	if err := validateExportID(exportID); err != nil {
		return "", err
	}
	if int64(len(content)) > s.maxBytes {
		return "", ErrArtifactTooLarge
	}
	digest := digestBytes(content)
	if expectedSHA != "" && digest != expectedSHA {
		return "", fmt.Errorf("%w: expected %s, produced %s", ErrArtifactIntegrity, expectedSHA, digest)
	}
	final := filepath.Join(s.artifacts, exportID+artifactSuffix)
	temp, err := os.CreateTemp(s.artifacts, ".export-*.tmp")
	if err != nil {
		return "", fmt.Errorf("export: create artifact temporary file: %w", err)
	}
	tempName := temp.Name()
	defer func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}()
	if err := temp.Chmod(0o600); err != nil {
		return "", fmt.Errorf("export: protect artifact: %w", err)
	}
	if _, err := temp.Write(content); err != nil {
		return "", fmt.Errorf("export: write artifact: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return "", fmt.Errorf("export: sync artifact: %w", err)
	}
	if err := temp.Close(); err != nil {
		return "", fmt.Errorf("export: close artifact: %w", err)
	}
	// Re-read the temporary file and verify the digest before it becomes visible. A write that
	// silently shortens or corrupts is caught here, not by a later reader.
	written, err := os.ReadFile(tempName)
	if err != nil {
		return "", fmt.Errorf("export: read back artifact: %w", err)
	}
	if digestBytes(written) != digest {
		return "", fmt.Errorf("%w: the artifact changed on disk", ErrArtifactIntegrity)
	}
	if err := os.Rename(tempName, final); err != nil {
		return "", fmt.Errorf("export: publish artifact: %w", err)
	}
	if err := os.Chmod(final, 0o600); err != nil {
		return "", fmt.Errorf("export: protect published artifact: %w", err)
	}
	if err := syncDir(s.artifacts); err != nil {
		return "", err
	}
	return exportID + artifactSuffix, nil
}

// OpenArtifact opens one artifact after verifying it is a regular private file.
func (s *artifactStorage) OpenArtifact(key string) (*os.File, int64, error) {
	path, err := s.artifactPath(key)
	if err != nil {
		return nil, 0, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: artifact is not a regular file", ErrUnsafeStorage)
	}
	if info.Size() > s.maxBytes {
		return nil, 0, ErrArtifactTooLarge
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	return file, info.Size(), nil
}

// VerifyArtifact re-reads one artifact and compares its SHA-256.
func (s *artifactStorage) VerifyArtifact(key string, expectedSHA string) (int64, error) {
	file, size, err := s.OpenArtifact(key)
	if err != nil {
		return 0, err
	}
	defer func() { _ = file.Close() }()
	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(file, s.maxBytes+1))
	if err != nil {
		return 0, fmt.Errorf("export: read artifact: %w", err)
	}
	if written > s.maxBytes {
		return 0, ErrArtifactTooLarge
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && actual != expectedSHA {
		return 0, fmt.Errorf("%w: expected %s, found %s", ErrArtifactIntegrity, expectedSHA, actual)
	}
	return size, nil
}

// DeleteArtifact removes one artifact. A missing file is not an error.
func (s *artifactStorage) DeleteArtifact(key string) error {
	path, err := s.artifactPath(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("export: remove artifact: %w", err)
	}
	return syncDir(s.artifacts)
}

// artifactPath resolves one storage key inside the artifact directory.
func (s *artifactStorage) artifactPath(key string) (string, error) {
	if !strings.HasSuffix(key, artifactSuffix) {
		return "", fmt.Errorf("%w: artifact key has an unexpected suffix", ErrUnsafeStorage)
	}
	exportID := strings.TrimSuffix(key, artifactSuffix)
	if err := validateExportID(exportID); err != nil {
		return "", err
	}
	path := filepath.Join(s.artifacts, key)
	if filepath.Dir(path) != s.artifacts {
		return "", fmt.Errorf("%w: artifact key escapes the storage directory", ErrUnsafeStorage)
	}
	return path, nil
}

// validateExportID checks the generated identity shape.
func validateExportID(exportID string) error {
	if !exportIDPattern.MatchString(exportID) {
		return fmt.Errorf("%w: export id is not canonical", ErrUnsafeStorage)
	}
	return nil
}

// writeStagedFile writes one file with mode 0600.
func writeStagedFile(dir, name string, content []byte) error {
	path := filepath.Join(dir, name)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("export: create staged file %q: %w", name, err)
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return fmt.Errorf("export: write staged file %q: %w", name, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("export: sync staged file %q: %w", name, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("export: close staged file %q: %w", name, err)
	}
	return os.Chmod(path, 0o600)
}

// readStagedFile reads one staged file with a size bound and a regular-file check.
func readStagedFile(dir, name string, maxBytes int64) ([]byte, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("%w: staged file name is not canonical", ErrUnsafeStorage)
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStagingMissing, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: staged file is not regular", ErrUnsafeStorage)
	}
	if info.Size() > maxBytes {
		return nil, ErrArtifactTooLarge
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("export: read staged file: %w", err)
	}
	return content, nil
}

// syncDir flushes a directory entry so a rename or removal survives a crash.
func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("export: open directory for sync: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("export: sync directory: %w", err)
	}
	return nil
}

// DigestBytes returns the lowercase hex SHA-256 of a payload.
func digestBytes(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// ArtifactFile is one file observed by the orphan scan.
type ArtifactFile struct {
	Name    string
	Size    int64
	ModTime time.Time
}

// ListArtifactFiles returns regular files in the artifact directory.
func (s *artifactStorage) ListArtifactFiles() ([]ArtifactFile, error) {
	entries, err := os.ReadDir(s.artifacts)
	if err != nil {
		return nil, fmt.Errorf("export: list artifact directory: %w", err)
	}
	files := make([]ArtifactFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, ArtifactFile{
			Name: entry.Name(), Size: info.Size(), ModTime: info.ModTime().UTC(),
		})
	}
	return files, nil
}

// StagingDirectory is one directory observed by the orphan scan.
type StagingDirectory struct {
	Name    string
	ModTime time.Time
}

// ListStagingDirectories returns directory names in the staging root.
func (s *artifactStorage) ListStagingDirectories() ([]StagingDirectory, error) {
	entries, err := os.ReadDir(s.staging)
	if err != nil {
		return nil, fmt.Errorf("export: list staging directory: %w", err)
	}
	directories := make([]StagingDirectory, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		directories = append(directories, StagingDirectory{Name: entry.Name(), ModTime: info.ModTime().UTC()})
	}
	return directories, nil
}

// RemoveStagingDirectory removes one orphan staging directory by its validated name.
func (s *artifactStorage) RemoveStagingDirectory(name string) error {
	if err := validateExportID(name); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(s.staging, name)); err != nil {
		return fmt.Errorf("export: remove orphan staging: %w", err)
	}
	return nil
}

// RemoveArtifactFile removes one orphan artifact or interrupted temporary file.
//
// A crash between CreateTemp and Rename leaves a `.export-*.tmp` file that no export row names.
// The orphan scan must be able to remove it, otherwise every sweep reports the same permanent
// error; only names this storage layer itself creates are accepted.
func (s *artifactStorage) RemoveArtifactFile(name string) error {
	var (
		path string
		err  error
	)
	if isOwnedArtifactTemp(name) {
		path = filepath.Join(s.artifacts, name)
	} else {
		path, err = s.artifactPath(name)
		if err != nil {
			return err
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("export: remove orphan artifact: %w", err)
	}
	return nil
}

// isOwnedArtifactTemp reports whether the name is one WriteArtifact's CreateTemp can produce.
//
// The check is deliberately structural: a base name with the exact prefix/suffix that contains
// no separator and no traversal segment. A caller cannot use this path to remove an arbitrary
// file from the private directory.
func isOwnedArtifactTemp(name string) bool {
	if name == "" || len(name) > 128 || filepath.Base(name) != name {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	return strings.HasPrefix(name, ".export-") && strings.HasSuffix(name, ".tmp")
}

// FreeBytes reports the free space available to the artifact directory.
func (s *artifactStorage) FreeBytes() (int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(s.root, &stat); err != nil {
		return 0, fmt.Errorf("export: read free disk space: %w", err)
	}
	return int64(stat.Bavail) * stat.Bsize, nil
}

// classifyStorageError maps a filesystem failure to a stable failure code.
func classifyStorageError(err error) domain.ExportFailureCode {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return domain.ExportFailureStorageFull
	case errors.Is(err, ErrArtifactTooLarge):
		return domain.ExportFailurePackageTooBig
	case errors.Is(err, ErrArtifactIntegrity):
		return domain.ExportFailureIntegrity
	case errors.Is(err, ErrStorageFull):
		return domain.ExportFailureStorageFull
	default:
		return domain.ExportFailureStorageWrite
	}
}
