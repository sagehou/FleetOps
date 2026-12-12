package enroll

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// hostInfo is the environment report used by the preflight and the enrollment payload.
type hostInfo struct {
	Hostname      string
	OS            string
	OSVersion     string
	Kernel        string
	Architecture  string
	MachineIDHash string
	Root          bool
	Systemd       bool
}

// preflightHost checks the platform, privileges, service manager and install directory.
//
// It does not read the bootstrap token and makes no network call; the caller performs the
// clock check afterwards. A failed preflight therefore cannot consume or leak the token.
func preflightHost(dataDir string) (hostInfo, error) {
	if runtime.GOOS != "linux" {
		return hostInfo{}, fmt.Errorf("fleetops-agent enrollment supports Linux only, not %s", runtime.GOOS)
	}
	architecture := runtime.GOARCH
	if architecture != "amd64" && architecture != "arm64" {
		return hostInfo{}, fmt.Errorf("unsupported architecture %q; use an amd64 or arm64 build", architecture)
	}
	hostname, err := os.Hostname()
	if err != nil {
		return hostInfo{}, fmt.Errorf("read hostname: %w", err)
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" || len(hostname) > 253 {
		return hostInfo{}, errors.New("the hostname is empty or too long")
	}
	if err := prepareDataDir(dataDir); err != nil {
		return hostInfo{}, err
	}
	osName, osVersion := readOSRelease("/etc/os-release")
	if osName == "" {
		osName = "linux"
	}
	kernel := readTrimmed("/proc/sys/kernel/osrelease")
	machineID := readTrimmed("/etc/machine-id")
	return hostInfo{
		Hostname:      hostname,
		OS:            osName,
		OSVersion:     osVersion,
		Kernel:        kernel,
		Architecture:  architecture,
		MachineIDHash: hashMachineID(machineID),
		Root:          os.Geteuid() == 0,
		Systemd:       isDirectory("/run/systemd/system"),
	}, nil
}

// prepareDataDir creates the state directory as 0700 and refuses an existing directory
// that other local accounts can read. The Agent key file has its own 0600 check, but a
// permissive parent would still let another account disrupt the install.
func prepareDataDir(dataDir string) error {
	info, err := os.Stat(dataDir)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("agent data directory %s is not a directory", dataDir)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("agent data directory %s is accessible by group or others; expected 0700", dataDir)
		}
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("inspect Agent data directory: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		if os.Geteuid() != 0 {
			return fmt.Errorf("create Agent data directory %s: %w (rerun with sudo or choose a writable --data-dir)", dataDir, err)
		}
		return fmt.Errorf("create Agent data directory: %w", err)
	}
	return nil
}

// hashMachineID produces the reported, non-secret machine identity.
//
// The raw machine-id is never sent. A fixed domain separator keeps this hash from being
// confused with a hash of the same bytes for another purpose.
func hashMachineID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	digest := sha256.Sum256([]byte("fleetops-machine-id:" + raw))
	return hex.EncodeToString(digest[:])
}

func readOSRelease(path string) (string, string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	var name, version string
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "ID":
			name = value
		case "VERSION_ID":
			version = value
		}
	}
	return name, version
}

func readTrimmed(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
