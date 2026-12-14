package packages

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

// Controlled package upgrades (Issue #26).
//
// Detection is deliberately read-only. This file is the separate mutation surface: it is reachable
// only from the Agent's package-upgrade executor for an approved task, and it invokes one fixed
// argv per manager with exact `name=version` / NEVRA operands derived from the approved batch.
// There is no shell, no command string, no arbitrary package argument and no repair verb.
//
// The package manager may install dependencies the plan did not name (a package's declared
// dependency closure is not optional), but the Agent never adds a package of its own choosing:
// the operands are exactly the approved targets. `--no-remove` (apt) and the absence of
// `--allowerasing` (dnf) keep the operation from removing unrelated packages.

// Upgrade bounds.
const (
	// MaxUpgradeBatch bounds one package-manager invocation. A batch is verified before the next
	// one starts, so a failure can stop the task with as little already-applied state as possible.
	MaxUpgradeBatch = 50
	// maxUpgradeTargets bounds one task's target list. It mirrors the plan's package target bound.
	maxUpgradeTargets = 499
	// maxPackageArgument bounds one package name, architecture or version token.
	maxPackageArgument = 256
)

// Upgrade applies the exact approved package versions through one fixed package-manager argv.
//
// The caller must already have checked the plan binding, disk, lock and reboot evidence. An error
// is one of the adapters package sentinels so the executor can report a stable machine reason; it
// never contains raw command output beyond the runner's bounded, credential-sanitized detail.
func (a *Adapter) Upgrade(ctx context.Context, manager string, targets []corepackages.UpgradeTarget) error {
	if !a.upgrades {
		return fmt.Errorf("%w: start the Agent with the package-upgrade flag", adapters.ErrPackageUpgradeUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if manager != "apt" && manager != "dnf" {
		return fmt.Errorf("%w: unsupported package manager %q", adapters.ErrCapabilityUnavailable, manager)
	}
	if len(targets) == 0 {
		return errors.New("a package upgrade requires at least one target")
	}
	if len(targets) > maxUpgradeTargets {
		return fmt.Errorf("a package upgrade may target at most %d packages", maxUpgradeTargets)
	}
	argv, err := upgradeArgv(manager, targets)
	if err != nil {
		return err
	}
	output, err := a.runUpgrade(ctx, argv)
	if err != nil {
		return err
	}
	if len(output) > a.maxOutputBytes {
		return fmt.Errorf("%w: %s produced more than %d bytes",
			adapters.ErrPackageOutputTooLarge, argv[0], a.maxOutputBytes)
	}
	return nil
}

// InstalledVersions reads the installed version of every requested package.
//
// The read is a whole-database query rather than a per-package lookup because a missing package
// would make dpkg-query exit non-zero and lose the rows that did exist. The parser keeps only the
// requested references, so the answer is the same and a partially applied batch is still
// visible.
func (a *Adapter) InstalledVersions(ctx context.Context, manager string, refs []corepackages.PackageRef) (map[string]string, error) {
	if !a.upgrades {
		return nil, fmt.Errorf("%w: start the Agent with the package-upgrade flag", adapters.ErrPackageUpgradeUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return map[string]string{}, nil
	}
	if len(refs) > maxUpgradeTargets {
		return nil, fmt.Errorf("an installed-version read may cover at most %d packages", maxUpgradeTargets)
	}
	for _, ref := range refs {
		if err := validatePackageName(ref.Name); err != nil {
			return nil, err
		}
		if ref.Architecture != "" {
			if err := validateArchitecture(ref.Architecture); err != nil {
				return nil, err
			}
		}
	}
	var argv []string
	switch manager {
	case "apt":
		argv = []string{"dpkg-query", "--show", "--showformat=${Package}\t${Version}\t${Architecture}\n"}
	case "dnf":
		argv = []string{"rpm", "--queryformat", "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n", "-qa"}
	default:
		return nil, fmt.Errorf("%w: unsupported package manager %q", adapters.ErrCapabilityUnavailable, manager)
	}
	output, err := a.runUpgrade(ctx, argv)
	if err != nil {
		return nil, err
	}
	var installed map[string]string
	if manager == "apt" {
		installed = parseDPKGInstalled(output)
	} else {
		installed = parseRPMInstalled(output)
	}
	return filterInstalledVersions(installed, refs), nil
}

// upgradeArgv builds the one fixed argv for a manager and an exact target batch.
func upgradeArgv(manager string, targets []corepackages.UpgradeTarget) ([]string, error) {
	specs := make([]string, 0, len(targets))
	for _, target := range targets {
		if err := validateUpgradeTarget(target); err != nil {
			return nil, err
		}
		spec, err := packageSpec(manager, target)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	if manager == "apt" {
		argv := []string{
			"apt-get",
			"--quiet=2",
			"--yes",
			"--no-install-recommends",
			"--no-remove",
			"-o", "Dpkg::Options::=--force-confdef",
			"-o", "Dpkg::Options::=--force-confold",
			"install",
			"--",
		}
		return append(argv, specs...), nil
	}
	// dnf's argument parser does not document `--` as an operand separator. Every spec is
	// validated to start with an alphanumeric character, so no package can be read as an option.
	argv := []string{
		"dnf",
		"--quiet",
		"--assumeyes",
		"--cacheonly",
		"--setopt=install_weak_deps=False",
		"install",
	}
	return append(argv, specs...), nil
}

// packageSpec renders the manager's exact-version operand.
func packageSpec(manager string, target corepackages.UpgradeTarget) (string, error) {
	switch manager {
	case "apt":
		name := target.Name
		if target.Architecture != "" && target.Architecture != "all" && target.Architecture != "noarch" {
			name += ":" + target.Architecture
		}
		return name + "=" + target.CandidateVersion, nil
	case "dnf":
		spec := target.Name + "-" + target.CandidateVersion
		if target.Architecture != "" {
			spec += "." + target.Architecture
		}
		return spec, nil
	default:
		return "", fmt.Errorf("%w: unsupported package manager %q", adapters.ErrCapabilityUnavailable, manager)
	}
}

// validateUpgradeTarget checks every operand before it becomes package-manager input.
func validateUpgradeTarget(target corepackages.UpgradeTarget) error {
	if err := validatePackageName(target.Name); err != nil {
		return err
	}
	if target.Architecture != "" {
		if err := validateArchitecture(target.Architecture); err != nil {
			return err
		}
	}
	if err := validateVersion(target.CurrentVersion); err != nil {
		return fmt.Errorf("current version: %w", err)
	}
	if err := validateVersion(target.CandidateVersion); err != nil {
		return fmt.Errorf("candidate version: %w", err)
	}
	if target.CurrentVersion == target.CandidateVersion {
		return errors.New("the candidate version must differ from the installed version")
	}
	return nil
}

// validatePackageName accepts the bounded name alphabet of Debian and RPM packages.
func validatePackageName(name string) error {
	if name == "" || len(name) > 200 {
		return errors.New("a package name of 1-200 characters is required")
	}
	for index, char := range name {
		alphanumeric := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9'
		if index == 0 {
			// The first character decides whether the manager reads the operand as an option.
			// A leading `-` would make `apt-get install -- -oAPTPolicy` an option rather than a
			// package, so only an alphanumeric is accepted here.
			if !alphanumeric {
				return fmt.Errorf("package name %q must start with an alphanumeric character", name)
			}
			continue
		}
		if alphanumeric || char == '+' || char == '.' || char == '_' || char == '-' {
			continue
		}
		return fmt.Errorf("package name %q contains an unsupported character", name)
	}
	return nil
}

// validateArchitecture accepts the bounded architecture alphabet used by apt and rpm.
func validateArchitecture(architecture string) error {
	if architecture == "" || len(architecture) > 64 {
		return errors.New("an architecture of 1-64 characters is required")
	}
	for index, char := range architecture {
		alphanumeric := char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
		if index == 0 {
			if !alphanumeric {
				return fmt.Errorf("architecture %q must start with a lowercase alphanumeric character", architecture)
			}
			continue
		}
		if alphanumeric || char == '_' || char == '-' {
			continue
		}
		return fmt.Errorf("architecture %q contains an unsupported character", architecture)
	}
	return nil
}

// validateVersion accepts the bounded version alphabet used by apt and rpm.
//
// A version is an operand, not a shell word: whitespace, quotes, slashes, `=`, `;`, `&`, `$`,
// backticks and NUL are refused. The alphabet is deliberately the union of Debian and RPM version
// characters, including the epoch colon and the tilde used for pre-releases.
func validateVersion(version string) error {
	if version == "" || len(version) > maxPackageArgument {
		return fmt.Errorf("a version of 1-%d characters is required", maxPackageArgument)
	}
	for index, char := range version {
		alphanumeric := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9'
		if index == 0 {
			if !alphanumeric {
				return fmt.Errorf("version %q must start with an alphanumeric character", version)
			}
			continue
		}
		if alphanumeric || char == '.' || char == '+' || char == '~' || char == ':' ||
			char == '-' || char == '_' {
			continue
		}
		return fmt.Errorf("version %q contains an unsupported character", version)
	}
	return nil
}

// runUpgrade invokes the runner with the upgrade timeout and classifies the failure.
func (a *Adapter) runUpgrade(ctx context.Context, argv []string) ([]byte, error) {
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	output, err := a.runner.Run(callCtx, argv)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %s exceeded %s", adapters.ErrPackageUpgradeTimeout, argv[0], a.timeout)
		}
		return nil, classifyUpgradeFailure(err)
	}
	if len(output) > a.maxOutputBytes {
		return nil, fmt.Errorf("%w: %s produced more than %d bytes",
			adapters.ErrPackageOutputTooLarge, argv[0], a.maxOutputBytes)
	}
	return output, nil
}

// classifyUpgradeFailure maps a runner failure onto the upgrade vocabulary.
func classifyUpgradeFailure(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", adapters.ErrPackageUpgradeTimeout, err)
	}
	var runErr *RunError
	if errors.As(err, &runErr) {
		switch runErr.Kind {
		case FailureNotFound:
			return fmt.Errorf("%w: %w", adapters.ErrCapabilityUnavailable, err)
		case FailurePermission:
			return fmt.Errorf("%w: %w", adapters.ErrPermissionDenied, err)
		case FailureRestricted:
			return fmt.Errorf("%w: %w", adapters.ErrCapabilityRestricted, err)
		case FailureLocked:
			return fmt.Errorf("%w: %w", adapters.ErrPackageManagerLocked, err)
		case FailureMetadata:
			return fmt.Errorf("%w: %w", adapters.ErrPackageMetadataUnavailable, err)
		case FailureOutputTooLarge:
			return fmt.Errorf("%w: %w", adapters.ErrPackageOutputTooLarge, err)
		case FailureDiskFull:
			return fmt.Errorf("%w: %w", adapters.ErrPackageDiskInsufficient, err)
		case FailureNeedsRepair:
			return fmt.Errorf("%w: %w", adapters.ErrPackageManagerNeedsRepair, err)
		case FailureNetwork:
			return fmt.Errorf("%w: %w", adapters.ErrPackageNetworkUnavailable, err)
		case FailureExit:
			return fmt.Errorf("%w: %w", adapters.ErrPackageUpgradeFailed, err)
		}
	}
	return fmt.Errorf("%w: %w", adapters.ErrPackageUpgradeFailed, err)
}

// filterInstalledVersions keeps only the requested package references.
//
// The result carries the exact `name\x00architecture` key and, when the name is unambiguous, a
// name-only key. The name-only key is what lets an apt detection with no architecture qualifier
// verify against dpkg's concrete architecture without guessing among multiarch rows.
func filterInstalledVersions(installed map[string]string, refs []corepackages.PackageRef) map[string]string {
	wanted := make(map[string]corepackages.PackageRef, len(refs))
	for _, ref := range refs {
		wanted[ref.Name+"\x00"+ref.Architecture] = ref
		wanted[ref.Name+"\x00"] = ref
	}
	filtered := make(map[string]string, len(refs)*2)
	nameVersions := make(map[string]string, len(refs))
	for nameAndArch, version := range installed {
		name, _, _ := strings.Cut(nameAndArch, "\x00")
		if _, ok := wanted[nameAndArch]; !ok {
			if _, ok := wanted[name+"\x00"]; !ok {
				continue
			}
		}
		filtered[nameAndArch] = version
		previous, seen := nameVersions[name]
		if !seen {
			nameVersions[name] = version
		} else if previous != version {
			nameVersions[name] = ""
		}
	}
	for name, version := range nameVersions {
		if version != "" {
			filtered[name+"\x00"] = version
		}
	}
	return filtered
}
