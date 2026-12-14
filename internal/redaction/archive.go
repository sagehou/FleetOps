package redaction

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Bounded recursive inspection of ZIP, TAR and GZIP attachments.
//
// The bounds are the baseline's defaults. They exist so a decompression bomb cannot turn one
// uploaded file into an unbounded read: a walk that hits any bound stops, reports which bound it
// hit, and the attachment is Unscanned. A truncated walk is never reported as complete, because
// "we scanned some of it" is a different claim from "we scanned it".
//
// A passphrase-protected archive is a specific exception. Its contents are not cracked, decrypted
// or scanned at all; it is marked Unscanned and may travel unchanged only with an explicit
// confirmation. Guessing a password would be a cracking attempt, and reporting a partial
// inspection of encrypted bytes would be a false clean.

// Archive bounds from the baseline.
const (
	// DefaultArchiveDepth is the default recursion depth.
	DefaultArchiveDepth = 5
	// DefaultArchiveExpandedBytes is the default total expanded size (500 MB).
	DefaultArchiveExpandedBytes int64 = 500 << 20
	// DefaultArchiveFiles is the default number of inspected entries.
	DefaultArchiveFiles = 5000
	// DefaultArchiveTime is the default wall-clock bound.
	DefaultArchiveTime = 60 * time.Second
)

// ArchiveLimits bounds one recursive walk.
type ArchiveLimits struct {
	Depth         int
	ExpandedBytes int64
	Files         int
	Time          time.Duration
}

// Normalize applies the default for every unset bound.
//
// Only a zero means "unset": a negative value is not a default request, it is a configuration
// error, and Validate refuses it rather than quietly substituting the default.
func (l ArchiveLimits) Normalize() ArchiveLimits {
	if l.Depth == 0 {
		l.Depth = DefaultArchiveDepth
	}
	if l.ExpandedBytes == 0 {
		l.ExpandedBytes = DefaultArchiveExpandedBytes
	}
	if l.Files == 0 {
		l.Files = DefaultArchiveFiles
	}
	if l.Time == 0 {
		l.Time = DefaultArchiveTime
	}
	return l
}

// Validate checks the configured bounds are sane.
func (l ArchiveLimits) Validate() error {
	if l.Depth < 1 || l.Depth > 32 {
		return fmt.Errorf("archive depth is outside [1, 32]: %d", l.Depth)
	}
	if l.ExpandedBytes < 1 || l.ExpandedBytes > 1<<33 {
		return errors.New("archive expanded-size bound is outside [1 byte, 8 GiB]")
	}
	if l.Files < 1 || l.Files > 1_000_000 {
		return errors.New("archive file bound is outside [1, 1000000]")
	}
	if l.Time < time.Second || l.Time > 10*time.Minute {
		return errors.New("archive time bound is outside [1s, 10m]")
	}
	return nil
}

// archiveWalk accumulates one bounded walk's state.
type archiveWalk struct {
	limits   ArchiveLimits
	deadline time.Time
	now      func() time.Time
	depth    int
	expanded int64
	files    int
	// encrypted reports a passphrase-protected archive anywhere in the walk.
	encrypted bool
	// limitHit is the first bound that stopped the walk.
	limitHit string
	// inspected counts entries whose bytes were actually read.
	inspected int
}

// ArchiveInspection is the result of walking one archive.
type ArchiveInspection struct {
	Stats domain.ArchiveScanStats
	// Complete is true when the walk covered every entry inside the bounds.
	Complete bool
	// Encrypted is true when a passphrase-protected archive was found.
	Encrypted bool
}

// InspectArchive walks an archive attachment within its bounds.
//
// A walk that hits a limit stops and reports incomplete; it does not silently return what it had
// as if the archive were fully read. A malformed archive is a failed walk, not an empty one.
func InspectArchive(content []byte, declaredType string, limits ArchiveLimits) (ArchiveInspection, error) {
	limits = limits.Normalize()
	if err := limits.Validate(); err != nil {
		return ArchiveInspection{}, err
	}
	started := time.Now()
	walk := &archiveWalk{limits: limits, now: time.Now, deadline: started.Add(limits.Time)}
	if err := walk.enter(content, declaredType, 1); err != nil {
		return ArchiveInspection{}, err
	}
	stats := domain.ArchiveScanStats{
		Depth:         walk.depth,
		ExpandedBytes: walk.expanded,
		Files:         walk.files,
		Elapsed:       int64(time.Since(started).Seconds()),
		Encrypted:     walk.encrypted,
		LimitHit:      walk.limitHit,
	}
	if err := stats.Validate(); err != nil {
		return ArchiveInspection{}, err
	}
	return ArchiveInspection{
		Stats:     stats,
		Complete:  walk.limitHit == "",
		Encrypted: walk.encrypted,
	}, nil
}

// enter inspects one archive payload at one depth.
func (w *archiveWalk) enter(content []byte, declaredType string, depth int) error {
	if depth > w.limits.Depth {
		w.hitLimit("depth")
		return nil
	}
	if depth > w.depth {
		w.depth = depth
	}
	if w.now().After(w.deadline) {
		w.hitLimit("time")
		return nil
	}
	switch declaredType {
	case "application/zip":
		return w.walkZip(content, depth)
	case "application/x-tar":
		return w.walkTar(content, depth)
	case "application/gzip":
		return w.walkGzip(content, depth)
	default:
		return nil
	}
}

// walkZip inspects every entry of a ZIP archive.
func (w *archiveWalk) walkZip(content []byte, depth int) error {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return fmt.Errorf("read ZIP archive: %w", err)
	}
	for _, entry := range reader.File {
		if stop := w.account(entry.Name, entry.UncompressedSize64); stop {
			return nil
		}
		if entry.Flags&0x1 != 0 {
			// The entry is passphrase-protected. Its bytes are never decrypted.
			w.encrypted = true
			continue
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		if entry.UncompressedSize64 > uint64(w.limits.ExpandedBytes-w.expanded) {
			w.hitLimit("expanded_bytes")
			return nil
		}
		nested, readErr := readZipEntry(entry, w.remainingBytes())
		if readErr != nil {
			if errors.Is(readErr, errEntryTooLarge) {
				w.hitLimit("expanded_bytes")
				return nil
			}
			return fmt.Errorf("read ZIP entry %q: %w", entry.Name, readErr)
		}
		w.expanded += int64(len(nested))
		w.inspected++
		nestedType := detectAttachmentType(nested)
		if nestedType == "application/zip" || nestedType == "application/x-tar" ||
			nestedType == "application/gzip" {
			if err := w.enter(nested, nestedType, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// walkTar inspects every entry of a TAR archive.
func (w *archiveWalk) walkTar(content []byte, depth int) error {
	reader := tar.NewReader(bytes.NewReader(content))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read TAR archive: %w", err)
		}
		if stop := w.account(header.Name, uint64(maxInt64(header.Size, 0))); stop {
			return nil
		}
		if !header.FileInfo().Mode().IsRegular() {
			continue
		}
		if header.Size > w.limits.ExpandedBytes-w.expanded {
			w.hitLimit("expanded_bytes")
			return nil
		}
		nested, readErr := io.ReadAll(io.LimitReader(reader, w.remainingBytes()+1))
		if readErr != nil {
			return fmt.Errorf("read TAR entry %q: %w", header.Name, readErr)
		}
		if int64(len(nested)) > w.remainingBytes() {
			w.hitLimit("expanded_bytes")
			return nil
		}
		w.expanded += int64(len(nested))
		w.inspected++
		nestedType := detectAttachmentType(nested)
		if nestedType == "application/zip" || nestedType == "application/x-tar" ||
			nestedType == "application/gzip" {
			if err := w.enter(nested, nestedType, depth+1); err != nil {
				return err
			}
		}
	}
}

// walkGzip inspects one gzip member and its payload.
func (w *archiveWalk) walkGzip(content []byte, depth int) error {
	reader, err := gzip.NewReader(bytes.NewReader(content))
	if err != nil {
		if errors.Is(err, gzip.ErrHeader) {
			return fmt.Errorf("read GZIP archive: %w", err)
		}
		return fmt.Errorf("read GZIP archive: %w", err)
	}
	defer func() { _ = reader.Close() }()
	if stop := w.account("gzip-member", 0); stop {
		return nil
	}
	payload, readErr := io.ReadAll(io.LimitReader(reader, w.remainingBytes()+1))
	if readErr != nil {
		return fmt.Errorf("read GZIP payload: %w", readErr)
	}
	if int64(len(payload)) > w.remainingBytes() {
		w.hitLimit("expanded_bytes")
		return nil
	}
	w.expanded += int64(len(payload))
	w.inspected++
	nestedType := detectAttachmentType(payload)
	switch nestedType {
	case "application/zip", "application/x-tar", "application/gzip":
		// A gzip member can wrap another archive, including another gzip. Every archive type the
		// walker knows is followed, so a gzip-in-gzip is bounded by the same depth, size, file and
		// time limits rather than being treated as opaque payload.
		return w.enter(payload, nestedType, depth+1)
	default:
		return nil
	}
}

// account counts one entry and reports whether the walk must stop.
func (w *archiveWalk) account(_ string, size uint64) bool {
	if w.now().After(w.deadline) {
		w.hitLimit("time")
		return true
	}
	w.files++
	if w.files > w.limits.Files {
		w.hitLimit("files")
		return true
	}
	if size > 0 && size > uint64(w.limits.ExpandedBytes) {
		w.hitLimit("expanded_bytes")
		return true
	}
	return false
}

// hitLimit records the first bound that stopped the walk.
func (w *archiveWalk) hitLimit(bound string) {
	if w.limitHit == "" {
		w.limitHit = bound
	}
}

// remainingBytes is how much of the expanded budget is left.
func (w *archiveWalk) remainingBytes() int64 {
	remaining := w.limits.ExpandedBytes - w.expanded
	if remaining < 0 {
		return 0
	}
	return remaining
}

// errEntryTooLarge reports a ZIP entry that decompressed past the budget.
var errEntryTooLarge = errors.New("archive entry exceeds the expanded-size bound")

// readZipEntry reads one entry with a hard byte bound.
func readZipEntry(entry *zip.File, limit int64) ([]byte, error) {
	reader, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	content, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, errEntryTooLarge
	}
	return content, nil
}

// maxInt64 returns the larger value.
func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// IsArchiveType reports whether the declared type is one the walker inspects.
func IsArchiveType(declaredType string) bool {
	switch declaredType {
	case "application/zip", "application/x-tar", "application/gzip":
		return true
	default:
		return false
	}
}
