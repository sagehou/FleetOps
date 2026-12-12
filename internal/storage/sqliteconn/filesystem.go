package sqliteconn

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultMountInfoPath is where Linux reports the mounted filesystems.
const DefaultMountInfoPath = "/proc/self/mountinfo"

// NetworkFilesystemTypes are the filesystem types that must never host a live SQLite WAL
// database.
//
// The list is an allowlist of known network/cluster filesystems rather than "anything that is
// not ext4": a new local filesystem must not be rejected just because this table predates it,
// while every documented shared filesystem is refused. SQLite's own documentation names POSIX
// advisory locking over a network filesystem as unsafe, and a WAL database additionally relies
// on shared memory that many network mounts do not implement.
var NetworkFilesystemTypes = []string{
	"nfs",
	"nfs4",
	"cifs",
	"smb3",
	"smbfs",
	"afs",
	"ceph",
	"glusterfs",
	"gfs",
	"gfs2",
	"ocfs2",
	"lustre",
	"9p",
	"virtiofs",
	"fuse.sshfs",
	"fuse.glusterfs",
	"fuse.ceph",
	"fuse.s3fs",
	"fuse.gcsfuse",
	"davfs",
}

// FilesystemInfo describes the mount that holds a path.
type FilesystemInfo struct {
	// Path is the queried path.
	Path string
	// MountPoint is the mount that contains it.
	MountPoint string
	// Type is the filesystem type reported by the kernel, for example ext4 or nfs4.
	Type string
	// Source is the device or remote export, kept for the operator message.
	Source string
	// ReadOnly reports whether the mount is read-only.
	ReadOnly bool
}

// IsNetwork reports whether the filesystem is a known network or cluster filesystem.
func (f FilesystemInfo) IsNetwork() bool {
	normalized := strings.ToLower(strings.TrimSpace(f.Type))
	for _, candidate := range NetworkFilesystemTypes {
		if normalized == candidate {
			return true
		}
	}
	// overlay, tmpfs, ext4, xfs, btrfs, zfs and friends are local. A FUSE mount that is not in
	// the list is treated as local: it may be a local userspace filesystem, and refusing every
	// FUSE mount would break legitimate container setups.
	return false
}

// String renders the mount for an operator-facing error or log line.
func (f FilesystemInfo) String() string {
	state := "read-write"
	if f.ReadOnly {
		state = "read-only"
	}
	return fmt.Sprintf("%s (%s on %s, %s)", f.Path, f.Type, f.MountPoint, state)
}

// DetectFilesystem reports which mount contains path, using the kernel mount table.
//
// It parses the table directly rather than shelling out to findmnt or stat -f: no external
// process is available in the distroless container image, and parsing is deterministic in tests
// because the table path is injectable.
func DetectFilesystem(mountInfoPath, path string) (FilesystemInfo, error) {
	if mountInfoPath == "" {
		mountInfoPath = DefaultMountInfoPath
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return FilesystemInfo{}, fmt.Errorf("resolve path %q: %w", path, err)
	}
	file, err := os.Open(mountInfoPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// A kernel without mountinfo (or a non-Linux test host) cannot prove the filesystem
			// is local, so the caller decides. Reporting the absence is honest; pretending the
			// path is local would silently disable the check.
			return FilesystemInfo{}, fmt.Errorf("read mount table %s: %w", mountInfoPath, err)
		}
		return FilesystemInfo{}, fmt.Errorf("read mount table %s: %w", mountInfoPath, err)
	}
	defer func() { _ = file.Close() }()

	best := FilesystemInfo{Path: absolute}
	bestLength := -1
	scanner := bufio.NewScanner(file)
	// mountinfo lines can be long with many optional fields; allow up to 1 MiB.
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		info, ok := parseMountInfoLine(scanner.Text())
		if !ok {
			continue
		}
		if !pathWithin(absolute, info.MountPoint) {
			continue
		}
		// The longest matching mount point is the mount that actually contains the path; a
		// bind mount over a parent directory must not be shadowed by the parent's entry.
		if len(info.MountPoint) > bestLength {
			best = info
			best.MountPoint = info.MountPoint
			bestLength = len(info.MountPoint)
		}
	}
	if err := scanner.Err(); err != nil {
		return FilesystemInfo{}, fmt.Errorf("read mount table %s: %w", mountInfoPath, err)
	}
	if bestLength < 0 {
		return FilesystemInfo{}, fmt.Errorf("no mount contains %s", absolute)
	}
	return best, nil
}

// parseMountInfoLine decodes one /proc/self/mountinfo record.
//
// Format: mountID parentID major:minor root mountPoint options optionalFields... - type source superOptions
func parseMountInfoLine(line string) (FilesystemInfo, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return FilesystemInfo{}, false
	}
	separator := -1
	for index, field := range fields {
		if field == "-" {
			separator = index
			break
		}
	}
	if separator < 0 || separator+2 >= len(fields) {
		return FilesystemInfo{}, false
	}
	info := FilesystemInfo{
		MountPoint: unescapeMountField(fields[4]),
		Type:       fields[separator+1],
		Source:     fields[separator+2],
		ReadOnly:   false,
	}
	for _, option := range strings.Split(fields[5], ",") {
		if option == "ro" {
			info.ReadOnly = true
		}
	}
	return info, true
}

// unescapeMountField reverses the octal escapes the kernel applies to spaces, tabs and
// backslashes in mount points.
func unescapeMountField(field string) string {
	if !strings.Contains(field, `\`) {
		return field
	}
	var builder strings.Builder
	builder.Grow(len(field))
	for index := 0; index < len(field); index++ {
		char := field[index]
		if char != '\\' || index+3 >= len(field) {
			builder.WriteByte(char)
			continue
		}
		code := field[index+1 : index+4]
		var value int
		if _, err := fmt.Sscanf(code, "%o", &value); err != nil || value <= 0 || value > 0xff {
			builder.WriteByte(char)
			continue
		}
		builder.WriteByte(byte(value))
		index += 3
	}
	return builder.String()
}

// pathWithin reports whether path is mountPoint or lies below it.
func pathWithin(path, mountPoint string) bool {
	if mountPoint == "/" {
		return strings.HasPrefix(path, "/")
	}
	if path == mountPoint {
		return true
	}
	return strings.HasPrefix(path, mountPoint+"/")
}

// CheckLocalDisk verifies that the directory holding a database lives on a local filesystem.
//
// It is the startup guard required by the project baseline: a shared NFS WAL database corrupts
// under concurrent writers, and the failure mode is silent data loss rather than an error.
// Callers pass the directory, not the file, because the file may not exist yet.
func CheckLocalDisk(mountInfoPath, directory string) (FilesystemInfo, error) {
	info, err := DetectFilesystem(mountInfoPath, directory)
	if err != nil {
		return FilesystemInfo{}, err
	}
	if info.IsNetwork() {
		return info, fmt.Errorf("%w: %s is a %s mount at %s", ErrNonLocalFilesystem, info.Path, info.Type, info.MountPoint)
	}
	return info, nil
}
