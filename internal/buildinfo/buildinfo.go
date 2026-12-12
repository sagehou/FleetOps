// Package buildinfo exposes build-time metadata shared by the Control Plane and
// Agent binaries.
//
// The values are injected at link time with -ldflags -X and are safe to read
// from any goroutine.
package buildinfo

import (
	"runtime"
	"runtime/debug"
)

// Variable names in this file are part of the linker contract; see the
// Makefile and .github/workflows/build.yml.
var (
	// Version is the release version, for example v0.1.0 or "dev".
	Version = "dev"
	// Commit is the short Git commit the binary was built from.
	Commit = "unknown"
	// BuildTime is the UTC build timestamp in RFC 3339 format.
	BuildTime = "unknown"
)

// Info is a machine-readable description of the running binary.
//
// JSON field names are language-neutral and must stay stable: they are part of
// the diagnostics surface, not localized user-facing text.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"buildTime"`
	GoVersion string `json:"goVersion"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
}

// Current returns the build information for the running binary.
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildTime: BuildTime,
		GoVersion: runtime.Version(),
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
	}
}

// ModuleVersion reports the module version recorded by the Go toolchain, or
// "(devel)" when the binary was built from a working tree.
func ModuleVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" {
		return "(devel)"
	}
	return bi.Main.Version
}
