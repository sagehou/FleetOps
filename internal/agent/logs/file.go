// Package logs implements the Agent's bounded log read path and its on-demand relay loop.
//
// The package is read-only. It resolves a registered file inside one configured root,
// rejects every symlink and traversal segment, and stops at the line, byte and deadline bound.
// It never writes a file, signals a process or changes a container.
package logs

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"golang.org/x/sys/unix"
)

// Defaults for the file source.
const (
	// DefaultFilePollInterval is how often a followed file is checked for new bytes.
	DefaultFilePollInterval = 500 * time.Millisecond
)

// FileSource reads registered files below one root.
type FileSource struct {
	root         string
	pollInterval time.Duration
}

var _ adapters.LogSource = (*FileSource)(nil)

// NewFileSource builds a file source.
//
// The root is made absolute and symlink-resolved once, so a later symlink swap inside the
// root cannot change what "inside the root" means. A missing root is accepted here and
// reported on the first read: a container or a minimal host should still start its Agent.
func NewFileSource(root string) (*FileSource, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, errors.New("a log root is required")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve log root: %w", err)
	}
	resolved := absolute
	if candidate, evalErr := filepath.EvalSymlinks(absolute); evalErr == nil {
		resolved = candidate
	}
	return &FileSource{root: filepath.Clean(resolved), pollInterval: DefaultFilePollInterval}, nil
}

// Read implements adapters.LogSource for a registered file.
func (f *FileSource) Read(ctx context.Context, request adapters.LogReadRequest, emit func(adapters.LogReadLine) error) error {
	if request.Source != adapters.LogSourceFile {
		return fmt.Errorf("%w: the file source only reads registered files", adapters.ErrDenied)
	}
	if err := domain.ValidateLogTarget(contract.LogSourceKindFile, request.Target); err != nil {
		return fmt.Errorf("%w: %v", adapters.ErrDenied, err)
	}
	full, err := f.resolve(request.Target)
	if err != nil {
		return err
	}
	file, info, err := openRegular(full)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	maxBytes := request.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	lines := request.Lines
	if lines <= 0 {
		lines = 200
	}
	emitted := 0
	bytesRead := 0
	emitLine := func(raw string) error {
		raw = strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		if emitted >= lines || bytesRead+len(raw) > maxBytes {
			return errLogBound
		}
		emitted++
		bytesRead += len(raw)
		return emit(adapters.LogReadLine{Stream: adapters.LogStreamFile, Message: raw})
	}

	if !request.Follow {
		// A query reads the tail that fits in the byte budget. Seeking avoids reading a
		// multi-gigabyte file only to discard its prefix; the ring keeps the last N lines
		// rather than the first N.
		offset := info.Size() - int64(maxBytes)
		if offset < 0 {
			offset = 0
		}
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			return fmt.Errorf("%w: seek log file: %v", adapters.ErrQueryFailed, err)
		}
		reader := bufio.NewReaderSize(io.LimitReader(file, int64(maxBytes)), 16<<10)
		if offset > 0 {
			// The first line starts before the window; drop the partial line instead of
			// returning a fragment as if it were a complete entry.
			if _, err := reader.ReadString('\n'); err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("%w: read log file: %v", adapters.ErrQueryFailed, err)
			}
		}
		ring := make([]string, 0, lines)
		ringBytes := 0
		truncatedByBytes := false
		for {
			raw, readErr := reader.ReadString('\n')
			if len(raw) > 0 {
				raw = strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
				ring = append(ring, raw)
				ringBytes += len(raw)
				for len(ring) > lines {
					// Dropping lines older than the requested tail is the requested
					// behaviour, not truncation: the caller asked for the last N.
					ringBytes -= len(ring[0])
					ring = ring[1:]
				}
				for ringBytes > maxBytes && len(ring) > 0 {
					ringBytes -= len(ring[0])
					ring = ring[1:]
					truncatedByBytes = true
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					return fmt.Errorf("%w: read log file: %v", adapters.ErrQueryFailed, readErr)
				}
				break
			}
		}
		for _, raw := range ring {
			if emitErr := emit(adapters.LogReadLine{Stream: adapters.LogStreamFile, Message: raw}); emitErr != nil {
				return emitErr
			}
		}
		if truncatedByBytes {
			return errLogBound
		}
		return nil
	}

	// Follow starts at the current end. A file has no timestamps, so replaying old bytes
	// would duplicate content the operator already read and could exceed the byte budget
	// before any new line appears.
	if _, err := file.Seek(info.Size(), io.SeekStart); err != nil {
		return fmt.Errorf("%w: seek log file: %v", adapters.ErrQueryFailed, err)
	}
	identity := info
	reader := bufio.NewReaderSize(file, 16<<10)
	for {
		for {
			raw, readErr := reader.ReadString('\n')
			if len(raw) > 0 {
				if emitErr := emitLine(raw); emitErr != nil {
					return emitErr
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					return fmt.Errorf("%w: read log file: %v", adapters.ErrQueryFailed, readErr)
				}
				break
			}
		}
		position, positionErr := file.Seek(0, io.SeekCurrent)
		if positionErr != nil {
			return fmt.Errorf("%w: read log file: %v", adapters.ErrQueryFailed, positionErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		timer := time.NewTimer(f.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		stat, statErr := os.Stat(full)
		if statErr != nil {
			return fmt.Errorf("%w: stat log file: %v", adapters.ErrQueryFailed, statErr)
		}
		if !os.SameFile(identity, stat) || stat.Size() < position {
			// Rotate or truncate: reopen from the beginning. The new file must still pass
			// the same component and regular-file checks.
			_ = file.Close()
			file, identity, err = openRegular(full)
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			reader = bufio.NewReaderSize(file, 16<<10)
			continue
		}
		if stat.Size() == position {
			continue
		}
		if _, err := file.Seek(position, io.SeekStart); err != nil {
			return fmt.Errorf("%w: seek log file: %v", adapters.ErrQueryFailed, err)
		}
		reader = bufio.NewReaderSize(file, 16<<10)
	}
}

// errLogBound stops a source when the requested line or byte bound is reached.
var errLogBound = errors.New("log bound reached")

// resolve turns a registered relative path into a path inside the root and rejects every
// absolute path, traversal segment and symlink component.
func (f *FileSource) resolve(target string) (string, error) {
	if strings.TrimSpace(target) == "" || strings.HasPrefix(target, "/") || strings.Contains(target, `\`) {
		return "", fmt.Errorf("%w: the log path is not relative", adapters.ErrDenied)
	}
	cleaned := path.Clean(target)
	if cleaned != target || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: the log path traverses", adapters.ErrDenied)
	}
	full := filepath.Join(f.root, filepath.FromSlash(cleaned))
	if full != f.root && !strings.HasPrefix(full, f.root+string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: the log path escapes the configured root", adapters.ErrDenied)
	}
	segments := strings.Split(cleaned, "/")
	current := f.root
	for index, segment := range segments {
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if err != nil {
			return "", fmt.Errorf("%w: stat log path: %v", adapters.ErrQueryFailed, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: a symlink is not a registered log file", adapters.ErrDenied)
		}
		if index < len(segments)-1 && !info.IsDir() {
			return "", fmt.Errorf("%w: a log path component is not a directory", adapters.ErrDenied)
		}
		if index == len(segments)-1 && !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: the registered path is not a regular file", adapters.ErrDenied)
		}
	}
	return full, nil
}

// openRegular opens a file without following a final symlink and proves it is regular.
func openRegular(full string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Open(full, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		// A race between the Lstat walk and the open is exactly what O_NOFOLLOW catches.
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, nil, fmt.Errorf("%w: a symlink is not a registered log file", adapters.ErrDenied)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, nil, fmt.Errorf("%w: the Agent may not read the log file", adapters.ErrPermissionDenied)
		}
		return nil, nil, fmt.Errorf("%w: open log file: %v", adapters.ErrQueryFailed, err)
	}
	file := os.NewFile(uintptr(fd), full)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("%w: stat log file: %v", adapters.ErrQueryFailed, err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, fmt.Errorf("%w: the registered path is not a regular file", adapters.ErrDenied)
	}
	return file, info, nil
}

// MultiSource routes a request to the Docker, journal or file source.
type MultiSource struct {
	Docker  adapters.LogSource
	Journal adapters.LogSource
	Files   adapters.LogSource
}

var _ adapters.LogSource = MultiSource{}

// Read routes by source kind and refuses an absent adapter instead of guessing.
func (m MultiSource) Read(ctx context.Context, request adapters.LogReadRequest, emit func(adapters.LogReadLine) error) error {
	var source adapters.LogSource
	switch request.Source {
	case adapters.LogSourceDocker:
		source = m.Docker
	case adapters.LogSourceJournal:
		source = m.Journal
	case adapters.LogSourceFile:
		source = m.Files
	default:
		return fmt.Errorf("%w: the log source kind is not declared", adapters.ErrDenied)
	}
	if source == nil {
		return fmt.Errorf("%w: the log source is not configured on this Agent", adapters.ErrCapabilityUnavailable)
	}
	return source.Read(ctx, request, emit)
}
