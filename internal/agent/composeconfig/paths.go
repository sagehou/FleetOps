package composeconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// validPathSegment reports whether one relative path component is in the controlled alphabet.
func validPathSegment(segment string) bool {
	if segment == "" || segment == "." || segment == ".." || len(segment) > 255 {
		return false
	}
	for _, character := range segment {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.' || character == '_' || character == '-':
		default:
			return false
		}
	}
	return true
}

// ValidateWorkingDir resolves the project root once.
//
// The root must be absolute, outside the filesystem root and free of traversal. A symlinked root
// is resolved so every component below it is checked against the real directory; a file below the
// root is never allowed to redirect the read outside it.
func ValidateWorkingDir(dir string) (string, error) {
	trimmed, err := validateWorkingDirSyntax(dir)
	if err != nil {
		return "", err
	}
	cleaned := filepath.Clean(trimmed)
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", fmt.Errorf("%w: resolve the project working directory: %v", ErrDenied, err)
	}
	cleaned = resolved
	info, err := os.Lstat(cleaned)
	if err != nil {
		return "", fmt.Errorf("%w: inspect the resolved project directory: %v", ErrDenied, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: the project working directory is not a directory", ErrDenied)
	}
	return filepath.Clean(cleaned), nil
}

// validateWorkingDirSyntax checks a project root without touching the filesystem.
//
// The Control Plane reads a snapshot recorded on another host, so it can validate the shape of
// the recorded root but cannot stat it. The Agent calls ValidateWorkingDir, which adds the
// directory and symlink checks.
func validateWorkingDirSyntax(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: a project working directory is required", ErrDenied)
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: the project working directory must be absolute", ErrDenied)
	}
	for _, part := range strings.Split(trimmed, string(filepath.Separator)) {
		if part == ".." {
			return "", fmt.Errorf("%w: the project working directory contains traversal", ErrDenied)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == string(filepath.Separator) {
		return "", fmt.Errorf("%w: the filesystem root cannot be a project directory", ErrDenied)
	}
	return cleaned, nil
}

// ValidateConfigRef maps one absolute config-file reference under a resolved root.
//
// The reference must be a plain regular file below the root. A `..` segment, a symlink in any
// component, a non-regular file and a path outside the root are refused before the file is
// opened. The relative path returned is the stable key stored in a snapshot.
func ValidateConfigRef(root, file string) (string, string, error) {
	trimmed := strings.TrimSpace(file)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", fmt.Errorf("%w: a Compose file path is required", ErrDenied)
	}
	if !filepath.IsAbs(trimmed) {
		return "", "", fmt.Errorf("%w: a Compose file path must be absolute", ErrDenied)
	}
	for _, part := range strings.Split(trimmed, string(filepath.Separator)) {
		if part == ".." {
			return "", "", fmt.Errorf("%w: the Compose file path contains traversal", ErrDenied)
		}
	}
	relative, err := filepath.Rel(root, filepath.Clean(trimmed))
	if err != nil || relative == "." || filepath.IsAbs(relative) ||
		relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: the Compose file is outside the project directory", ErrDenied)
	}
	parts := strings.Split(relative, string(filepath.Separator))
	for _, part := range parts {
		if !validPathSegment(part) {
			return "", "", fmt.Errorf("%w: the Compose file name contains an unsupported character", ErrDenied)
		}
	}
	absolute := filepath.Join(root, relative)
	info, err := os.Lstat(absolute)
	if err != nil {
		return "", "", fmt.Errorf("%w: inspect the Compose file: %v", ErrDenied, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", "", fmt.Errorf("%w: a symbolic link is refused", ErrDenied)
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("%w: a non-regular file is refused", ErrDenied)
	}
	// EvalSymlinks is checked as well as Lstat: a symlinked parent directory would otherwise
	// redirect the absolute path outside the root while the final component stays regular.
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil || resolved != absolute {
		return "", "", fmt.Errorf("%w: the Compose file path resolves through a symbolic link", ErrDenied)
	}
	return filepath.Clean(relative), absolute, nil
}

// validateRestorePathSyntax checks a relative restore path without touching the filesystem.
//
// The Control Plane reads a snapshot recorded on another host, so it can validate the shape of a
// path but cannot stat it. The Agent calls ValidateRestorePath, which adds the component and
// symlink checks.
func validateRestorePathSyntax(root, relative string) (string, error) {
	trimmed := strings.TrimSpace(relative)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: a restore path is required", ErrDenied)
	}
	if filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: a restore path must be relative", ErrDenied)
	}
	parts := strings.Split(trimmed, string(filepath.Separator))
	for _, part := range parts {
		if !validPathSegment(part) {
			return "", fmt.Errorf("%w: a restore path contains an unsupported component", ErrDenied)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: a restore path contains traversal", ErrDenied)
	}
	absolute := filepath.Join(root, cleaned)
	if !strings.HasPrefix(absolute, root+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: a restore path escapes the project directory", ErrDenied)
	}
	return absolute, nil
}

// ValidateRestorePath maps a snapshot's relative path to an absolute target.
//
// The target does not have to exist yet, so the final component is not opened. Every existing
// component below the root is checked for a symlink, and an existing target must be a regular
// file. The actual write is performed by the privileged helper adapter, never by this package.
func ValidateRestorePath(root, relative string) (string, error) {
	trimmed := strings.TrimSpace(relative)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: a restore path is required", ErrDenied)
	}
	if filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: a restore path must be relative", ErrDenied)
	}
	parts := strings.Split(trimmed, string(filepath.Separator))
	for _, part := range parts {
		if !validPathSegment(part) {
			return "", fmt.Errorf("%w: a restore path contains an unsupported component", ErrDenied)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: a restore path contains traversal", ErrDenied)
	}
	absolute := filepath.Join(root, cleaned)
	if !strings.HasPrefix(absolute, root+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: a restore path escapes the project directory", ErrDenied)
	}
	current := root
	for _, part := range strings.Split(cleaned, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("%w: inspect a restore path component: %v", ErrDenied, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: a restore path resolves through a symbolic link", ErrDenied)
		}
		if !info.IsDir() && current != absolute {
			return "", fmt.Errorf("%w: a restore path component is not a directory", ErrDenied)
		}
	}
	return absolute, nil
}

// fileRead is one bounded Compose file read.
type fileRead struct {
	Content []byte
	SHA256  string
	Size    int64
	// Truncated reports a file larger than the read bound. Content is nil and SHA256 is empty
	// because the package hashes only a complete file.
	Truncated bool
}

// ReadConfigFile reads one already-validated Compose file.
//
// The file is opened with O_NOFOLLOW and the opened file's identity is compared with the earlier
// Lstat, so a path swapped for a symlink between validation and read is refused. At most
// maxBytes are read; a larger file is reported as truncated metadata rather than parsed.
func ReadConfigFile(root, file string, maxBytes int64) (fileRead, error) {
	if maxBytes <= 0 {
		maxBytes = MaxFileBytes
	}
	_, absolute, err := ValidateConfigRef(root, file)
	if err != nil {
		return fileRead{}, err
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return fileRead{}, fmt.Errorf("%w: inspect the Compose file: %v", ErrDenied, err)
	}
	if info.Size() > maxBytes {
		return fileRead{Size: info.Size(), Truncated: true}, nil
	}
	handle, err := os.OpenFile(absolute, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fileRead{}, fmt.Errorf("%w: open the Compose file: %v", ErrDenied, err)
	}
	defer func() { _ = handle.Close() }()
	opened, err := handle.Stat()
	if err != nil {
		return fileRead{}, fmt.Errorf("%w: stat the open Compose file: %v", ErrDenied, err)
	}
	if !os.SameFile(info, opened) {
		return fileRead{}, fmt.Errorf("%w: the Compose file changed identity while being read", ErrDenied)
	}
	if !opened.Mode().IsRegular() {
		return fileRead{}, fmt.Errorf("%w: a non-regular file is refused", ErrDenied)
	}
	bounded := io.LimitReader(handle, maxBytes+1)
	content, err := io.ReadAll(bounded)
	if err != nil {
		return fileRead{}, fmt.Errorf("%w: read the Compose file: %v", ErrDenied, err)
	}
	if int64(len(content)) > maxBytes {
		return fileRead{Size: opened.Size(), Truncated: true}, nil
	}
	sum := sha256.Sum256(content)
	return fileRead{
		Content: content,
		SHA256:  "sha256:" + hex.EncodeToString(sum[:]),
		Size:    opened.Size(),
	}, nil
}
