// Package files collects bounded fingerprints of operator-registered files.
//
// # Why registration, not a directory scan
//
// An Agent that could fingerprint any path would be an arbitrary file reader. Every path is
// therefore registered at process start, must be absolute, and is inspected without following a
// symlink. The collector reads a file only to hash it, and keeps content only when the
// registration explicitly allows a text diff and the path is not classified as sensitive.
//
// # What is never retained
//
// A `.env`, private key, database, binary or secret-looking path is hashed and never kept. Its
// fingerprint reports path, SHA-256, size, mtime, owner and mode; a change is a hash change, not
// a content diff. The same rules apply to a file that is merely binary or larger than the content
// bound: the hash is still evidence, the bytes are not.
package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sagehou/FleetOps/internal/drift"
)

// Default bounds for one registered file.
const (
	// DefaultMaxHashBytes is the largest file that is hashed in full. A larger file is reported
	// with metadata only and `hash_skipped=true`, so a multi-gigabyte database cannot stall the
	// collection loop.
	DefaultMaxHashBytes int64 = 32 << 20
	// DefaultMaxContentBytes is the largest content kept for a line diff.
	DefaultMaxContentBytes int = 1 << 20
	// readChunk is the streaming read size.
	readChunk = 32 << 10
)

// Registration is one operator-approved path.
type Registration struct {
	// Path is the cleaned absolute path.
	Path string
	// AllowContent permits a bounded text diff for a non-sensitive regular file.
	AllowContent bool
}

// ParseRegistrations validates the startup registration.
//
// An empty or relative path is an operator error and fails startup rather than silently
// watching nothing. Content permission is checked against the registered set: a path that is not
// registered cannot be made readable by naming it only in the content list.
func ParseRegistrations(paths, contentPaths []string) ([]Registration, error) {
	registered := make(map[string]Registration, len(paths))
	order := make([]string, 0, len(paths))
	for _, raw := range paths {
		cleaned, err := cleanRegisteredPath(raw)
		if err != nil {
			return nil, err
		}
		if _, duplicate := registered[cleaned]; duplicate {
			continue
		}
		registered[cleaned] = Registration{Path: cleaned}
		order = append(order, cleaned)
	}
	content := make(map[string]struct{}, len(contentPaths))
	for _, raw := range contentPaths {
		cleaned, err := cleanRegisteredPath(raw)
		if err != nil {
			return nil, err
		}
		content[cleaned] = struct{}{}
	}
	for path := range content {
		registration, found := registered[path]
		if !found {
			return nil, fmt.Errorf("content diff requested for unregistered path %q", path)
		}
		registration.AllowContent = true
		registered[path] = registration
	}
	out := make([]Registration, 0, len(order))
	for _, path := range order {
		out = append(out, registered[path])
	}
	return out, nil
}

// cleanRegisteredPath validates one absolute, traversal-free path.
func cleanRegisteredPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("a registered file path is required")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("a registered file path contains a NUL byte")
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("registered file path %q must be absolute", trimmed)
	}
	// Reject traversal before cleaning: filepath.Clean would collapse `/etc/../shadow` into a
	// perfectly ordinary path, which would accept an operator mistake instead of reporting it.
	for _, part := range strings.Split(trimmed, string(filepath.Separator)) {
		if part == ".." {
			return "", fmt.Errorf("registered file path %q contains a traversal segment", trimmed)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == string(filepath.Separator) {
		return "", errors.New("the filesystem root cannot be registered as one file")
	}
	return cleaned, nil
}

// Config configures a Collector.
type Config struct {
	Registrations []Registration
	// MaxHashBytes and MaxContentBytes default to the package bounds.
	MaxHashBytes    int64
	MaxContentBytes int
}

// Collector fingerprints the registered paths.
type Collector struct {
	registrations   []Registration
	maxHashBytes    int64
	maxContentBytes int
}

// New validates a collector.
func New(config Config) (*Collector, error) {
	if len(config.Registrations) == 0 {
		return nil, errors.New("at least one registered file is required")
	}
	if config.MaxHashBytes <= 0 {
		config.MaxHashBytes = DefaultMaxHashBytes
	}
	if config.MaxContentBytes <= 0 {
		config.MaxContentBytes = DefaultMaxContentBytes
	}
	if config.MaxContentBytes > int(config.MaxHashBytes) {
		return nil, errors.New("content limit must not exceed the hash limit")
	}
	seen := make(map[string]struct{}, len(config.Registrations))
	for index, registration := range config.Registrations {
		cleaned, err := cleanRegisteredPath(registration.Path)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[cleaned]; duplicate {
			return nil, fmt.Errorf("registered file %q is listed twice", cleaned)
		}
		seen[cleaned] = struct{}{}
		config.Registrations[index].Path = cleaned
	}
	return &Collector{
		registrations:   append([]Registration(nil), config.Registrations...),
		maxHashBytes:    config.MaxHashBytes,
		maxContentBytes: config.MaxContentBytes,
	}, nil
}

// Collect produces one file observation.
//
// A missing registered file is omitted from Items, which lets the engine report a removal. A
// path that exists but cannot be inspected safely (a symlink, a non-regular file, a permission
// denial) is named in FailedKeys instead: an unreadable file must not look deleted.
func (c *Collector) Collect(ctx context.Context) drift.Observation {
	observation := drift.Observation{Kind: drift.KindFile, Complete: true}
	for _, registration := range c.registrations {
		if err := ctx.Err(); err != nil {
			observation.Complete = false
			return observation
		}
		fingerprint, removed, err := c.collectOne(ctx, registration)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				observation.Complete = false
			}
			observation.FailedKeys = append(observation.FailedKeys, registration.Path)
		case removed:
			// The file is gone. Omitting it lets the engine detect a removal when this is a
			// complete observation.
		default:
			observation.Items = append(observation.Items, fingerprint)
		}
	}
	return observation
}

// collectOne fingerprints one path.
func (c *Collector) collectOne(ctx context.Context,
	registration Registration) (drift.Fingerprint, bool, error) {
	info, err := os.Lstat(registration.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return drift.Fingerprint{}, true, nil
		}
		return drift.Fingerprint{}, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return drift.Fingerprint{}, false, errors.New("a symbolic link is refused")
	}
	if !info.Mode().IsRegular() {
		return drift.Fingerprint{}, false, errors.New("a non-regular file is refused")
	}

	sensitive := IsSensitivePath(registration.Path)
	contentAllowed := registration.AllowContent && !sensitive
	hash, content, hashSkipped, contentTruncated, binary, err := c.read(ctx, registration.Path, info,
		contentAllowed)
	if err != nil {
		return drift.Fingerprint{}, false, err
	}
	if binary {
		content = nil
		contentAllowed = false
	}
	uid, gid := ownerIDs(info)
	fields := map[string]drift.Field{
		"path":           drift.NewField(registration.Path, false),
		"size":           drift.NewField(strconv.FormatInt(info.Size(), 10), false),
		"mtime":          drift.NewField(info.ModTime().UTC().Format(time.RFC3339Nano), false),
		"uid":            drift.NewField(strconv.FormatUint(uint64(uid), 10), false),
		"gid":            drift.NewField(strconv.FormatUint(uint64(gid), 10), false),
		"mode":           drift.NewField(fmt.Sprintf("%04o", info.Mode().Perm()), false),
		"file_type":      drift.NewField("regular", false),
		"sha256":         drift.NewField(hash, false),
		"hash_skipped":   drift.NewField(strconv.FormatBool(hashSkipped), false),
		"sensitive_path": drift.NewField(strconv.FormatBool(sensitive), false),
		"content_diff":   drift.NewField(strconv.FormatBool(contentAllowed && !binary), false),
	}
	fingerprint, err := drift.ComputeFile(registration.Path, "", registration.Path, sensitive,
		fields, content, contentAllowed && !binary, contentTruncated)
	if err != nil {
		return drift.Fingerprint{}, false, err
	}
	return fingerprint, false, nil
}

// read hashes a file and optionally keeps a bounded prefix for a content diff.
//
// The file is opened with O_NOFOLLOW and its stat identity is compared with the earlier Lstat, so
// a path swapped for a symlink between the two calls is refused rather than followed.
func (c *Collector) read(ctx context.Context, path string, info os.FileInfo,
	keepContent bool) (string, []byte, bool, bool, bool, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", nil, false, false, false, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return "", nil, false, false, false, err
	}
	if !os.SameFile(info, opened) {
		return "", nil, false, false, false, errors.New("the file changed identity while being read")
	}

	digest := sha256.New()
	var content bytes.Buffer
	contentTruncated := false
	hashSkipped := false
	binary := false
	buffer := make([]byte, readChunk)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", nil, false, false, false, err
		}
		n, readErr := file.Read(buffer)
		if n > 0 {
			digest.Write(buffer[:n])
			if bytes.IndexByte(buffer[:n], 0) >= 0 {
				binary = true
			}
			if keepContent && !binary {
				remaining := c.maxContentBytes - content.Len()
				if remaining > 0 {
					take := n
					if take > remaining {
						take = remaining
					}
					content.Write(buffer[:take])
					if take < n {
						contentTruncated = true
					}
				} else {
					contentTruncated = true
				}
			}
			total += int64(n)
			if total > c.maxHashBytes {
				hashSkipped = true
				break
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", nil, false, false, false, readErr
		}
	}
	if hashSkipped {
		return "", nil, true, contentTruncated, binary, nil
	}
	if contentTruncated {
		content.Reset()
	}
	return hex.EncodeToString(digest.Sum(nil)), content.Bytes(), false, contentTruncated, binary, nil
}

// ownerIDs returns the file owner and group, or zero when the platform does not expose them.
func ownerIDs(info os.FileInfo) (uint32, uint32) {
	stat, ok := info.Sys().(*unix.Stat_t)
	if !ok {
		return 0, 0
	}
	return stat.Uid, stat.Gid
}

// IsSensitivePath classifies a path whose content must never be kept.
//
// The classification is intentionally broad. A false positive costs a content diff and leaves
// the hash evidence intact; a false negative would put a secret in a line diff.
func IsSensitivePath(path string) bool {
	lowerPath := strings.ToLower(filepath.Clean(path))
	// These files are credential tables in their entirety, not ordinary text that happens to
	// contain a secret. Their backup copies are equally sensitive: Debian's passwd/shadow/
	// gshadow tools leave `name-` beside the live file.
	knownCredentialTables := map[string]struct{}{
		"/etc/passwd": {}, "/etc/passwd-": {},
		"/etc/shadow": {}, "/etc/shadow-": {},
		"/etc/gshadow": {}, "/etc/gshadow-": {},
		"/etc/master.passwd": {}, "/etc/security/opasswd": {},
	}
	if _, known := knownCredentialTables[lowerPath]; known {
		return true
	}

	base := strings.ToLower(filepath.Base(lowerPath))
	switch base {
	case ".env", ".netrc", ".pgpass", "shadow", "shadow-", "gshadow", "gshadow-",
		"passwd", "passwd-", "master.passwd":
		return true
	}
	// A backup copy keeps the same secret even though its name has a suffix.
	if strings.HasSuffix(base, "-") {
		switch strings.TrimSuffix(base, "-") {
		case "shadow", "gshadow", "passwd":
			return true
		}
	}
	prefixes := []string{".env.", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "password"}
	for _, prefix := range prefixes {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	// OpenSSH host private keys and their public halves are both treated as sensitive: the
	// public half is not secret, but classifying it conservatively keeps a renamed private
	// key from slipping through as ordinary text.
	if strings.HasPrefix(base, "ssh_host_") && strings.Contains(base, "_key") {
		return true
	}
	markers := []string{"secret", "credential", "passwd", "token", "private", "apikey", "api-key"}
	for _, marker := range markers {
		if strings.Contains(base, marker) {
			return true
		}
	}
	extensions := []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".db", ".sqlite",
		".sqlite3", ".db-wal", ".db-shm", ".bin", ".so", ".dll", ".exe", ".zip", ".gz", ".xz"}
	for _, extension := range extensions {
		if strings.HasSuffix(base, extension) {
			return true
		}
	}
	return strings.HasPrefix(lowerPath, "/etc/ssl/private/")
}
