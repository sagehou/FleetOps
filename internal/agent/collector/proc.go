// Package collector implements the Agent's read-only host collectors.
//
// #10 owns the metric and platform collection. Every read goes through a configured
// prefix so a test can present a synthetic /proc and /sys instead of depending on the
// runner's CPU, memory or filesystem. There is no shell, no argv and no write operation:
// a collector observes, it never changes the host.
package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"golang.org/x/sys/unix"
)

// Defaults used when the caller does not override a path.
const (
	// DefaultProcRoot is the Linux procfs mount point.
	DefaultProcRoot = "/proc"
	// DefaultSysRoot is the Linux sysfs mount point.
	DefaultSysRoot = "/sys"
	// defaultDiskRoot is the filesystem whose capacity is reported by default.
	defaultDiskRoot = "/"
)

// Config configures a ProcCollector.
type Config struct {
	// ProcRoot is the procfs root. Empty uses DefaultProcRoot.
	ProcRoot string
	// SysRoot is the sysfs root. Empty uses DefaultSysRoot.
	SysRoot string
	// DiskRoots are the mount points whose capacity is sampled. Empty uses "/".
	DiskRoots []string
	// Now supplies the collection instant. A nil function uses the system clock.
	Now func() time.Time
}

// ProcCollector samples host metrics and static platform identity from procfs/sysfs.
type ProcCollector struct {
	procRoot  string
	sysRoot   string
	diskRoots []string
	now       func() time.Time

	mu           sync.Mutex
	previous     cpuTimes
	havePrevious bool
}

var (
	_ adapters.MetricsSource = (*ProcCollector)(nil)
	_ adapters.OSHost        = (*ProcCollector)(nil)
)

// NewProcCollector validates the configuration.
func NewProcCollector(config Config) (*ProcCollector, error) {
	procRoot := config.ProcRoot
	if procRoot == "" {
		procRoot = DefaultProcRoot
	}
	sysRoot := config.SysRoot
	if sysRoot == "" {
		sysRoot = DefaultSysRoot
	}
	diskRoots := append([]string(nil), config.DiskRoots...)
	if len(diskRoots) == 0 {
		diskRoots = []string{defaultDiskRoot}
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	for _, root := range diskRoots {
		if root == "" {
			return nil, fmt.Errorf("disk root must not be empty")
		}
	}
	return &ProcCollector{
		procRoot:  procRoot,
		sysRoot:   sysRoot,
		diskRoots: diskRoots,
		now:       now,
	}, nil
}

// cpuTimes is the aggregate CPU accounting from /proc/stat, in clock ticks.
type cpuTimes struct {
	total uint64
	idle  uint64
}

// Sample reads one host metrics sample.
//
// CPU usage needs two observations, so the first call reports zero and remembers the
// counters. That is deliberate: inventing a value from boot-time totals would report an
// average since boot as if it were the current load.
func (c *ProcCollector) Sample(ctx context.Context) (adapters.HostMetrics, error) {
	if err := ctx.Err(); err != nil {
		return adapters.HostMetrics{}, err
	}
	now := c.now().UTC()

	cpu, err := c.readCPU()
	if err != nil {
		return adapters.HostMetrics{}, err
	}
	c.mu.Lock()
	percent := 0.0
	if c.havePrevious && cpu.total > c.previous.total {
		deltaTotal := cpu.total - c.previous.total
		deltaIdle := cpu.idle - c.previous.idle
		if deltaTotal > 0 && deltaIdle <= deltaTotal {
			percent = float64(deltaTotal-deltaIdle) / float64(deltaTotal) * 100
		}
	}
	c.previous = cpu
	c.havePrevious = true
	c.mu.Unlock()

	memory, err := c.readMemory()
	if err != nil {
		return adapters.HostMetrics{}, err
	}
	load, err := c.readLoad()
	if err != nil {
		return adapters.HostMetrics{}, err
	}
	uptime, err := c.readUptime()
	if err != nil {
		return adapters.HostMetrics{}, err
	}
	networks, err := c.readNetwork()
	if err != nil {
		return adapters.HostMetrics{}, err
	}
	disks, err := c.readDisks()
	if err != nil {
		return adapters.HostMetrics{}, err
	}

	return adapters.HostMetrics{
		Provenance: adapters.Provenance{
			Source:         "procfs",
			CollectedAt:    now,
			ClockSyncState: adapters.ClockSyncUnknown,
		},
		CPUPercent:       percent,
		MemoryUsedBytes:  memory.used,
		MemoryTotalBytes: memory.total,
		Load1:            load[0],
		Load5:            load[1],
		Load15:           load[2],
		UptimeSeconds:    int64(uptime),
		Disks:            disks,
		Networks:         networks,
	}, nil
}

// Info reads the static platform identity.
func (c *ProcCollector) Info(ctx context.Context) (adapters.OSInfo, error) {
	if err := ctx.Err(); err != nil {
		return adapters.OSInfo{}, err
	}
	now := c.now().UTC()
	identity := readOSRelease(filepath.Join(c.procRoot, "..", "etc", "os-release"))
	if identity.os == "" {
		identity.os = "linux"
	}
	kernel, err := os.ReadFile(filepath.Join(c.procRoot, "sys", "kernel", "osrelease"))
	if err != nil {
		return adapters.OSInfo{}, fmt.Errorf("read kernel release: %w", err)
	}
	uptime, err := c.readUptime()
	if err != nil {
		return adapters.OSInfo{}, err
	}
	return adapters.OSInfo{
		Provenance: adapters.Provenance{
			Source:         "procfs",
			CollectedAt:    now,
			ClockSyncState: adapters.ClockSyncUnknown,
		},
		Name:           identity.os,
		Version:        identity.version,
		Kernel:         strings.TrimSpace(string(kernel)),
		Arch:           contractArchitecture(runtime.GOARCH),
		Virtualization: c.detectVirtualization(),
		UptimeSeconds:  int64(uptime),
	}, nil
}

// contractArchitecture maps the Go architecture onto the contract's declared values.
func contractArchitecture(arch string) string {
	switch arch {
	case "amd64", "arm64":
		return arch
	default:
		return "unknown"
	}
}

// readOSRelease parses the two identity fields the contract exposes.
func readOSRelease(path string) osIdentity {
	data, err := os.ReadFile(path)
	if err != nil {
		return osIdentity{}
	}
	var identity osIdentity
	for _, line := range strings.Split(string(data), "\n") {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch key {
		case "ID":
			identity.os = value
		case "VERSION_ID":
			identity.version = value
		}
	}
	return identity
}

// osIdentity is the subset of os-release the contract exposes.
type osIdentity struct {
	os      string
	version string
}

// detectVirtualization reports the hypervisor from the kernel's own signal.
//
// A missing file means "none" rather than "unknown": a bare-metal host simply has no
// hypervisor flag and no product name. The value is a stable machine identifier.
func (c *ProcCollector) detectVirtualization() string {
	cpuinfo, err := os.ReadFile(filepath.Join(c.procRoot, "cpuinfo"))
	if err != nil || !strings.Contains(string(cpuinfo), "hypervisor") {
		return "none"
	}
	product, err := os.ReadFile(filepath.Join(c.sysRoot, "class", "dmi", "id", "product_name"))
	if err == nil {
		name := strings.ToLower(strings.TrimSpace(string(product)))
		if name != "" {
			return name
		}
	}
	return "hypervisor"
}

// readCPU parses the aggregate CPU line.
func (c *ProcCollector) readCPU() (cpuTimes, error) {
	data, err := os.ReadFile(filepath.Join(c.procRoot, "stat"))
	if err != nil {
		return cpuTimes{}, fmt.Errorf("read cpu accounting: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		if len(fields) < 4 {
			return cpuTimes{}, fmt.Errorf("cpu accounting has %d fields, want at least 4", len(fields))
		}
		// user, nice, system, idle, iowait, irq, softirq, steal. guest and guest_nice are
		// excluded because the kernel already includes them in user and nice.
		values := make([]uint64, 0, 8)
		for index := 0; index < len(fields) && index < 8; index++ {
			value, err := strconv.ParseUint(fields[index], 10, 64)
			if err != nil {
				return cpuTimes{}, fmt.Errorf("parse cpu field %d: %w", index, err)
			}
			values = append(values, value)
		}
		var total uint64
		for _, value := range values {
			total += value
		}
		idle := values[3]
		if len(values) > 4 {
			idle += values[4]
		}
		return cpuTimes{total: total, idle: idle}, nil
	}
	return cpuTimes{}, fmt.Errorf("cpu accounting line is missing")
}

// memorySample is the memory totals in bytes.
type memorySample struct {
	total uint64
	used  uint64
}

// readMemory parses /proc/meminfo.
func (c *ProcCollector) readMemory() (memorySample, error) {
	data, err := os.ReadFile(filepath.Join(c.procRoot, "meminfo"))
	if err != nil {
		return memorySample{}, fmt.Errorf("read memory accounting: %w", err)
	}
	values := make(map[string]uint64, 8)
	for _, line := range strings.Split(string(data), "\n") {
		key, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		value, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		values[key] = value * 1024 // meminfo reports kibibytes.
	}
	total := values["MemTotal"]
	if total == 0 {
		return memorySample{}, fmt.Errorf("meminfo has no MemTotal")
	}
	available := values["MemAvailable"]
	if available == 0 {
		available = values["MemFree"]
	}
	if available > total {
		available = total
	}
	return memorySample{total: total, used: total - available}, nil
}

// readLoad parses the three load averages.
func (c *ProcCollector) readLoad() ([3]float64, error) {
	var load [3]float64
	data, err := os.ReadFile(filepath.Join(c.procRoot, "loadavg"))
	if err != nil {
		return load, fmt.Errorf("read load average: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return load, fmt.Errorf("load average has %d fields, want 3", len(fields))
	}
	for index := 0; index < 3; index++ {
		value, err := strconv.ParseFloat(fields[index], 64)
		if err != nil {
			return load, fmt.Errorf("parse load average %d: %w", index, err)
		}
		load[index] = value
	}
	return load, nil
}

// readUptime parses the first field of /proc/uptime.
func (c *ProcCollector) readUptime() (float64, error) {
	data, err := os.ReadFile(filepath.Join(c.procRoot, "uptime"))
	if err != nil {
		return 0, fmt.Errorf("read uptime: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, fmt.Errorf("uptime is empty")
	}
	value, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse uptime: %w", err)
	}
	return value, nil
}

// readNetwork parses per-interface cumulative counters.
func (c *ProcCollector) readNetwork() ([]adapters.NetworkCounters, error) {
	data, err := os.ReadFile(filepath.Join(c.procRoot, "net", "dev"))
	if err != nil {
		return nil, fmt.Errorf("read network counters: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	var counters []adapters.NetworkCounters
	for _, line := range lines {
		name, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse rx bytes for %s: %w", name, err)
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse tx bytes for %s: %w", name, err)
		}
		counters = append(counters, adapters.NetworkCounters{Interface: name, RxBytes: rx, TxBytes: tx})
	}
	return counters, nil
}

// readDisks reports capacity and inode usage for every configured root.
func (c *ProcCollector) readDisks() ([]adapters.DiskUsage, error) {
	disks := make([]adapters.DiskUsage, 0, len(c.diskRoots))
	for _, root := range c.diskRoots {
		var stat unix.Statfs_t
		if err := unix.Statfs(root, &stat); err != nil {
			return nil, fmt.Errorf("stat filesystem %s: %w", root, err)
		}
		blockSize := uint64(stat.Bsize)
		total := stat.Blocks * blockSize
		used := (stat.Blocks - stat.Bfree) * blockSize
		disks = append(disks, adapters.DiskUsage{
			MountPoint:  root,
			TotalBytes:  total,
			UsedBytes:   used,
			TotalInodes: stat.Files,
			UsedInodes:  stat.Files - stat.Ffree,
		})
	}
	return disks, nil
}
