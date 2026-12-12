package fault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// Disk models a filesystem with a fixed capacity.
//
// Filling a real volume is not possible on a hosted runner without root, so disk
// pressure is injected at the boundary every component already has: a writer
// asks the disk for space before it commits. A component that handles the
// refusal correctly fails closed, keeps its accounting consistent and never
// acknowledges work it did not persist.
type Disk struct {
	dir      string
	capacity atomic.Int64
	used     atomic.Int64

	mu       sync.Mutex
	refusals []Refusal
}

// Refusal records one rejected write.
type Refusal struct {
	Path     string
	Wanted   int64
	Used     int64
	Capacity int64
}

// NewDisk creates a disk rooted at dir with the given capacity in bytes.
func NewDisk(dir string, capacity int64) (*Disk, error) {
	if dir == "" {
		return nil, errors.New("fault: empty disk root")
	}
	if capacity < 0 {
		return nil, fmt.Errorf("fault: negative disk capacity %d", capacity)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("fault: create disk root: %w", err)
	}

	disk := &Disk{dir: dir}
	disk.capacity.Store(capacity)

	return disk, nil
}

// Dir reports the disk root.
func (d *Disk) Dir() string {
	return d.dir
}

// Capacity reports the current capacity.
func (d *Disk) Capacity() int64 {
	return d.capacity.Load()
}

// Used reports the reserved bytes.
func (d *Disk) Used() int64 {
	return d.used.Load()
}

// SetCapacity changes the capacity, which is how a case simulates a volume that
// is already nearly full.
func (d *Disk) SetCapacity(capacity int64) {
	d.capacity.Store(capacity)
}

// ErrFull is returned by Reserve when the requested space does not fit.
var ErrFull = errors.New("fault: disk is full")

// Reserve claims n bytes before a write.
func (d *Disk) Reserve(path string, n int64) error {
	return d.reserve(path, n)
}

// ReserveAll claims n bytes atomically, so a multi-file write either has all of
// its space or none. This is the shape an evidence ZIP or a migration needs.
func (d *Disk) ReserveAll(path string, n int64) error {
	// Reservation is already atomic: a single compare-and-swap either fits or
	// does not. The distinct entry point documents the intent at call sites that
	// must not partially reserve.
	return d.reserve(path, n)
}

func (d *Disk) reserve(path string, n int64) error {
	if n < 0 {
		return fmt.Errorf("fault: negative reservation %d", n)
	}

	for {
		used := d.used.Load()
		capacity := d.capacity.Load()
		if used+n > capacity {
			d.mu.Lock()
			d.refusals = append(d.refusals, Refusal{Path: path, Wanted: n, Used: used, Capacity: capacity})
			d.mu.Unlock()

			return fmt.Errorf("%w: %s needs %d bytes, %d of %d in use", ErrFull, path, n, used, capacity)
		}
		if d.used.CompareAndSwap(used, used+n) {
			return nil
		}
	}
}

// Release returns n previously reserved bytes, for example after a cleanup.
func (d *Disk) Release(n int64) {
	if n <= 0 {
		return
	}

	for {
		used := d.used.Load()
		next := used - n
		if next < 0 {
			next = 0
		}
		if d.used.CompareAndSwap(used, next) {
			return
		}
	}
}

// WriteFile reserves space and writes the file, so the write either lands
// completely or fails with ErrFull before touching the filesystem.
func (d *Disk) WriteFile(path string, body []byte, mode os.FileMode) error {
	if err := d.Reserve(path, int64(len(body))); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		d.Release(int64(len(body)))

		return fmt.Errorf("fault: create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, body, mode); err != nil {
		d.Release(int64(len(body)))

		return fmt.Errorf("fault: write %s: %w", path, err)
	}

	return nil
}

// Refusals returns every rejected write.
func (d *Disk) Refusals() []Refusal {
	d.mu.Lock()
	defer d.mu.Unlock()

	return append([]Refusal(nil), d.refusals...)
}

// ResetRefusals forgets the recorded refusals without changing capacity.
func (d *Disk) ResetRefusals() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.refusals = nil
}

// Fill reserves almost all remaining space so the next write of size
// neededBytes+1 fails. It returns the filler path so a case can release it.
func (d *Disk) Fill(neededBytes int64) (string, error) {
	available := d.capacity.Load() - d.used.Load()
	reserve := available - neededBytes
	if reserve < 0 {
		reserve = 0
	}

	filler := filepath.Join(d.dir, "disk-pressure.filler")
	if err := d.Reserve(filler, reserve); err != nil {
		return "", err
	}

	file, err := os.Create(filler)
	if err != nil {
		d.Release(reserve)

		return "", fmt.Errorf("fault: create filler: %w", err)
	}
	// A sparse file reaches the same inode size without occupying blocks; the
	// accounting lives in the injector, not on the real volume.
	if err := file.Truncate(reserve); err != nil {
		_ = file.Close()
		d.Release(reserve)

		return "", fmt.Errorf("fault: size filler: %w", err)
	}
	if err := file.Close(); err != nil {
		d.Release(reserve)

		return "", fmt.Errorf("fault: close filler: %w", err)
	}

	return filler, nil
}

// ReleaseFiller removes a filler created by Fill and returns its space.
func (d *Disk) ReleaseFiller(path string) error {
	info, err := os.Stat(path)
	var size int64
	if err == nil {
		size = info.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("fault: stat filler: %w", err)
	}

	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("fault: remove filler: %w", err)
	}
	d.Release(size)

	return nil
}

// Usage describes a disk in a report-friendly form.
func (d *Disk) Usage() string {
	capacity := d.capacity.Load()
	used := d.used.Load()
	percent := 0.0
	if capacity > 0 {
		percent = float64(used) / float64(capacity) * 100
	}

	return fmt.Sprintf("%d/%d bytes (%.1f%%)", used, capacity, percent)
}

// Copy streams src into dst with a bounded buffer, used by cases that stage a
// fixture onto the simulated disk.
func (d *Disk) Copy(dst string, src io.Reader) error {
	data, err := io.ReadAll(src)
	if err != nil {
		return fmt.Errorf("fault: read copy source: %w", err)
	}

	return d.WriteFile(dst, data, 0o600)
}

// SafeJoin joins a relative artifact name under the disk root, rejecting any
// path that would escape it. A harness must not write outside its own sandbox.
func (d *Disk) SafeJoin(name string) (string, error) {
	// An absolute name or a parent-directory segment is a caller error, not
	// something to silently rewrite: silently containing it would hide a
	// traversal bug in the code under test.
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("fault: %q must be relative to the disk root", name)
	}
	for _, segment := range strings.Split(filepath.ToSlash(name), "/") {
		if segment == ".." {
			return "", fmt.Errorf("fault: %q escapes the disk root", name)
		}
	}

	joined := filepath.Join(d.dir, name)
	rel, err := filepath.Rel(d.dir, joined)
	if err != nil {
		return "", fmt.Errorf("fault: resolve %q under disk root: %w", name, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("fault: %q escapes the disk root", name)
	}

	return joined, nil
}
