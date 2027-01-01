//go:build linux

package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// reserveInvocation consumes a verified invocation before the accepted audit.
// Keep markers independent of log rotation. A crash between the two writes
// can waste a nonce but cannot authorize another call. Only a digest computed
// by fillRecord and the last admissible instant enter the filename.
func (j *Journal) reserveInvocation(digest string, expires, now time.Time) error {
	if !validNonceDigest(digest) {
		return protocol.ErrAuditUnavailable
	}
	path := j.path + ".replay"
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return protocol.ErrAuditUnavailable
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return protocol.ErrAuditUnavailable
	}
	defer func() { _ = dir.Close() }()
	fd := int(dir.Fd())
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&0o777 != 0o700 {
		return protocol.ErrAuditUnavailable
	}
	// Separate opens take separate locks, including across overlapping restarts.
	if unix.Flock(fd, unix.LOCK_EX) != nil {
		return protocol.ErrAuditUnavailable
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return protocol.ErrAuditUnavailable
	}
	err = parent.Sync()
	if closeErr := parent.Close(); err != nil || closeErr != nil {
		return protocol.ErrAuditUnavailable
	}
	entries, err := dir.ReadDir(maxNonceEntries + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > maxNonceEntries {
		return protocol.ErrAuditUnavailable
	}
	live := 0
	for _, entry := range entries {
		key, stamp, ok := strings.Cut(entry.Name(), ".")
		if !ok || !validNonceDigest(key) || !entry.Type().IsRegular() {
			return protocol.ErrAuditUnavailable
		}
		until, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil || until <= 0 {
			return protocol.ErrAuditUnavailable
		}
		if now.After(time.Unix(0, until)) {
			if unix.Unlinkat(fd, entry.Name(), 0) != nil {
				return protocol.ErrAuditUnavailable
			}
			continue
		}
		if key == digest {
			return protocol.ErrNonceReplayed
		}
		live++
	}
	if live >= maxNonceEntries {
		return protocol.ErrBusy
	}
	name := digest + "." + strconv.FormatInt(expires.Add(protocol.MaxClockSkew).UnixNano(), 10)
	marker, err := unix.Openat(fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return protocol.ErrAuditUnavailable
	}
	err = unix.Fsync(marker)
	if closeErr := unix.Close(marker); err != nil || closeErr != nil || dir.Sync() != nil {
		return protocol.ErrAuditUnavailable
	}
	return nil
}

func validNonceDigest(key string) bool {
	if len(key) != sha256.Size*2 || key != strings.ToLower(key) {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}

// reserveConfirmation consumes one Control Plane write confirmation before the accepted audit.
//
// It uses its own root-owned directory so log rotation cannot erase it, flushes the marker and
// parent directory, and never prunes a consumed confirmation id: a replay with the same id is
// refused forever even if a caller presents a different expiry or fresh nonce. The directory is
// bounded; reaching the bound fails closed rather than evicting a consumed id.
func (j *Journal) reserveConfirmation(confirmationID, bindingDigest string, expires, _ time.Time) error {
	if strings.TrimSpace(confirmationID) == "" || len(confirmationID) > protocol.MaxIdentifierLength ||
		!strings.HasPrefix(bindingDigest, "sha256:") || len(bindingDigest) != len("sha256:")+64 {
		return protocol.ErrAuditUnavailable
	}
	sum := sha256.Sum256([]byte("confirmation\x00" + confirmationID))
	key := hex.EncodeToString(sum[:])
	path := j.path + ".confirmations"
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return protocol.ErrAuditUnavailable
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return protocol.ErrAuditUnavailable
	}
	defer func() { _ = dir.Close() }()
	fd := int(dir.Fd())
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || int(stat.Uid) != os.Geteuid() || stat.Mode&0o777 != 0o700 {
		return protocol.ErrAuditUnavailable
	}
	if unix.Flock(fd, unix.LOCK_EX) != nil {
		return protocol.ErrAuditUnavailable
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return protocol.ErrAuditUnavailable
	}
	err = parent.Sync()
	if closeErr := parent.Close(); err != nil || closeErr != nil {
		return protocol.ErrAuditUnavailable
	}
	entries, err := dir.ReadDir(maxNonceEntries + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > maxNonceEntries {
		return protocol.ErrAuditUnavailable
	}
	for _, entry := range entries {
		entryKey, stamp, ok := strings.Cut(entry.Name(), ".")
		if !ok || !validNonceDigest(entryKey) || !entry.Type().IsRegular() {
			return protocol.ErrAuditUnavailable
		}
		if _, err := strconv.ParseInt(stamp, 10, 64); err != nil {
			return protocol.ErrAuditUnavailable
		}
		if entryKey == key {
			return protocol.ErrConfirmationReplayed
		}
	}
	if len(entries) >= maxNonceEntries {
		return protocol.ErrBusy
	}
	name := key + "." + strconv.FormatInt(expires.Add(protocol.MaxClockSkew).UnixNano(), 10)
	marker, err := unix.Openat(fd, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return protocol.ErrAuditUnavailable
	}
	err = unix.Fsync(marker)
	if closeErr := unix.Close(marker); err != nil || closeErr != nil || dir.Sync() != nil {
		return protocol.ErrAuditUnavailable
	}
	return nil
}
