package collector_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/collector"
)

// procFixture is a synthetic /proc, /etc and /sys tree.
type procFixture struct {
	root string
	proc string
	sys  string
	now  time.Time
}

// newProcFixture writes the files the collector reads.
func newProcFixture(t *testing.T) *procFixture {
	t.Helper()
	root := t.TempDir()
	fixture := &procFixture{
		root: root,
		proc: filepath.Join(root, "proc"),
		sys:  filepath.Join(root, "sys"),
		now:  time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
	}
	for _, directory := range []string{
		filepath.Join(fixture.proc, "net"),
		filepath.Join(fixture.proc, "sys", "kernel"),
		filepath.Join(root, "etc"),
		filepath.Join(fixture.sys, "class", "dmi", "id"),
	} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatalf("create %s: %v", directory, err)
		}
	}
	writeFile(t, filepath.Join(fixture.proc, "stat"),
		"cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\n")
	writeFile(t, filepath.Join(fixture.proc, "meminfo"),
		"MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 400 kB\n")
	writeFile(t, filepath.Join(fixture.proc, "loadavg"), "0.5 1.5 2.5 1/100 1234\n")
	writeFile(t, filepath.Join(fixture.proc, "uptime"), "123.5 456.0\n")
	writeFile(t, filepath.Join(fixture.proc, "net", "dev"),
		"Inter-|   Receive                                                |  Transmit\n"+
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
			"    lo: 10 0 0 0 0 0 0 0 10 0 0 0 0 0 0 0\n"+
			"  eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n")
	writeFile(t, filepath.Join(fixture.proc, "cpuinfo"),
		"processor\t: 0\nflags\t\t: fpu vme hypervisor\n")
	writeFile(t, filepath.Join(fixture.proc, "sys", "kernel", "osrelease"), "6.1.0-test\n")
	writeFile(t, filepath.Join(fixture.root, "etc", "os-release"),
		"NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n")
	writeFile(t, filepath.Join(fixture.sys, "class", "dmi", "id", "product_name"), "KVM\n")
	return fixture
}

// writeFile writes a small fixture file.
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestProcCollectorSamplesMetrics proves each collected series is derived from the fixture,
// not from the runner's real host.
func TestProcCollectorSamplesMetrics(t *testing.T) {
	t.Parallel()

	fixture := newProcFixture(t)
	diskRoot := t.TempDir()
	source, err := collector.NewProcCollector(collector.Config{
		ProcRoot:  fixture.proc,
		SysRoot:   fixture.sys,
		DiskRoots: []string{diskRoot},
		Now:       func() time.Time { return fixture.now },
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}

	first, err := source.Sample(context.Background())
	if err != nil {
		t.Fatalf("first sample: %v", err)
	}
	if first.CPUPercent != 0 {
		t.Errorf("first CPU sample = %v, want 0 until a delta exists", first.CPUPercent)
	}
	if first.MemoryTotalBytes != 1000*1024 || first.MemoryUsedBytes != 600*1024 {
		t.Errorf("memory = used %d / total %d", first.MemoryUsedBytes, first.MemoryTotalBytes)
	}
	if first.Load1 != 0.5 || first.Load5 != 1.5 || first.Load15 != 2.5 {
		t.Errorf("load = %v/%v/%v", first.Load1, first.Load5, first.Load15)
	}
	if first.UptimeSeconds != 123 {
		t.Errorf("uptime = %d, want 123", first.UptimeSeconds)
	}
	if len(first.Disks) != 1 || first.Disks[0].MountPoint != diskRoot || first.Disks[0].TotalBytes == 0 {
		t.Errorf("disks = %+v", first.Disks)
	}
	if len(first.Networks) != 1 || first.Networks[0].Interface != "eth0" ||
		first.Networks[0].RxBytes != 1000 || first.Networks[0].TxBytes != 2000 {
		t.Errorf("networks = %+v", first.Networks)
	}
	if !first.Provenance.CollectedAt.Equal(fixture.now) {
		t.Errorf("collected at = %v, want %v", first.Provenance.CollectedAt, fixture.now)
	}

	// 200 more clock ticks, of which 100 are idle: 50% busy.
	writeFile(t, filepath.Join(fixture.proc, "stat"),
		"cpu  200 0 100 900 0 0 0 0 0 0\n")
	second, err := source.Sample(context.Background())
	if err != nil {
		t.Fatalf("second sample: %v", err)
	}
	if second.CPUPercent != 50 {
		t.Errorf("second CPU sample = %v, want 50", second.CPUPercent)
	}
}

// TestProcCollectorReadsPlatformIdentity proves inventory gets OS, kernel, arch and
// virtualization from the fixture.
func TestProcCollectorReadsPlatformIdentity(t *testing.T) {
	t.Parallel()

	fixture := newProcFixture(t)
	source, err := collector.NewProcCollector(collector.Config{
		ProcRoot:  fixture.proc,
		SysRoot:   fixture.sys,
		DiskRoots: []string{t.TempDir()},
		Now:       func() time.Time { return fixture.now },
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	info, err := source.Info(context.Background())
	if err != nil {
		t.Fatalf("read platform identity: %v", err)
	}
	if info.Name != "debian" || info.Version != "12" {
		t.Errorf("OS identity = %q %q", info.Name, info.Version)
	}
	if info.Kernel != "6.1.0-test" {
		t.Errorf("kernel = %q", info.Kernel)
	}
	if info.Arch != runtime.GOARCH && info.Arch != "unknown" {
		t.Errorf("architecture = %q", info.Arch)
	}
	if info.Virtualization != "kvm" {
		t.Errorf("virtualization = %q, want kvm", info.Virtualization)
	}
	if info.UptimeSeconds != 123 {
		t.Errorf("uptime = %d, want 123", info.UptimeSeconds)
	}
}

// TestProcCollectorReportsNoHypervisorAsNone proves a bare-metal host is reported as
// "none" rather than an empty or invented value.
func TestProcCollectorReportsNoHypervisorAsNone(t *testing.T) {
	t.Parallel()

	fixture := newProcFixture(t)
	writeFile(t, filepath.Join(fixture.proc, "cpuinfo"),
		"processor\t: 0\nflags\t\t: fpu vme\n")
	source, err := collector.NewProcCollector(collector.Config{
		ProcRoot:  fixture.proc,
		SysRoot:   fixture.sys,
		DiskRoots: []string{t.TempDir()},
		Now:       func() time.Time { return fixture.now },
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	info, err := source.Info(context.Background())
	if err != nil {
		t.Fatalf("read platform identity: %v", err)
	}
	if info.Virtualization != "none" {
		t.Errorf("virtualization = %q, want none without a hypervisor flag", info.Virtualization)
	}
}

// TestProcCollectorReportsMissingInputs proves a broken fixture is an error, not zero data.
func TestProcCollectorReportsMissingInputs(t *testing.T) {
	t.Parallel()

	empty := t.TempDir()
	source, err := collector.NewProcCollector(collector.Config{
		ProcRoot:  empty,
		SysRoot:   empty,
		DiskRoots: []string{t.TempDir()},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	if _, err := source.Sample(context.Background()); err == nil {
		t.Fatal("sampling an empty proc tree succeeded")
	}
	if _, err := source.Info(context.Background()); err == nil {
		t.Fatal("reading platform identity from an empty tree succeeded")
	}
}

// TestProcCollectorHonoursCancellation proves a cancelled collection does no host reads.
func TestProcCollectorHonoursCancellation(t *testing.T) {
	t.Parallel()

	fixture := newProcFixture(t)
	source, err := collector.NewProcCollector(collector.Config{
		ProcRoot:  fixture.proc,
		SysRoot:   fixture.sys,
		DiskRoots: []string{t.TempDir()},
	})
	if err != nil {
		t.Fatalf("build collector: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Sample(ctx); err == nil {
		t.Fatal("a cancelled sample succeeded")
	}
}
