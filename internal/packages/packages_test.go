package packages_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/packages"
)

var (
	planNow      = time.Date(2026, 4, 1, 9, 0, 0, 0, time.UTC)
	planNodeID   = domain.NodeID("11111111-1111-5111-8111-111111111111")
	securityRepo = "Ubuntu:24.04/noble-security"
)

func update(name, arch, current, candidate, repository string, security bool,
	kind domain.PackageUpdateKind) domain.PackageUpdate {
	source := "none"
	if security {
		source = "repository"
	}
	return domain.PackageUpdate{
		Name:             name,
		Architecture:     arch,
		CurrentVersion:   current,
		CandidateVersion: candidate,
		Repository:       repository,
		Security:         security,
		SecuritySource:   source,
		Kind:             kind,
	}
}

func stateFixture(updates ...domain.PackageUpdate) domain.PackageUpdateState {
	return domain.PackageUpdateState{
		NodeID:  planNodeID,
		Manager: "apt",
		Distribution: domain.PackageDistribution{
			ID:      "ubuntu",
			Version: "24.04",
			Like:    []string{"debian"},
		},
		Supported:         true,
		State:             domain.PackageAvailabilityAvailable,
		Detail:            "collected",
		CollectedAt:       planNow.Add(-time.Hour),
		ReceivedAt:        planNow.Add(-time.Hour + time.Minute),
		Updates:           updates,
		Disk:              domain.PackageDisk{Known: true, Path: "/", FreeBytes: 10 << 30, TotalBytes: 40 << 30},
		MetadataCacheOnly: true,
	}
}

func TestParsePayloadReadsTheVersionedSnapshot(t *testing.T) {
	t.Parallel()

	raw := map[string]any{
		"version": "1",
		"manager": "apt",
		"distribution": map[string]any{
			"id": "ubuntu", "version": "24.04", "like": []any{"debian"},
		},
		"supported":    true,
		"state":        "available",
		"detail":       "collected",
		"collected_at": planNow.Format(time.RFC3339Nano),
		"updates": []any{map[string]any{
			"name": "libssl3", "architecture": "amd64",
			"current_version": "3.0.2-0ubuntu1.10", "candidate_version": "3.0.2-0ubuntu1.15",
			"repository": securityRepo, "security": true, "security_source": "repository",
			"kind": "library",
		}},
		"reboot_required":        false,
		"reboot_required_source": "reboot_required_file_absent",
		"disk":                   map[string]any{"known": true, "path": "/", "free_bytes": 10, "total_bytes": 20},
		"metadata_cache_only":    true,
		"truncated":              false,
	}
	payload, err := packages.ParsePayload(raw)
	if err != nil {
		t.Fatalf("ParsePayload: %v", err)
	}
	if payload.Manager != "apt" || payload.State != "available" || len(payload.Updates) != 1 {
		t.Fatalf("payload = %+v", payload)
	}
	if !payload.Updates[0].Security || payload.Updates[0].Kind != "library" {
		t.Errorf("update = %+v", payload.Updates[0])
	}
}

func TestParsePayloadRefusesMalformedSnapshots(t *testing.T) {
	t.Parallel()

	valid := func() map[string]any {
		return map[string]any{
			"version": "1", "manager": "apt",
			"distribution": map[string]any{"id": "ubuntu", "version": "24.04"},
			"supported":    true, "state": "available", "detail": "collected",
			"collected_at": planNow.Format(time.RFC3339Nano),
			"updates":      []any{}, "reboot_required": false,
			"disk":                map[string]any{"known": false, "free_bytes": 0, "total_bytes": 0},
			"metadata_cache_only": true, "truncated": false,
		}
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"empty", func(m map[string]any) { delete(m, "manager") }},
		{"unknown version", func(m map[string]any) { m["version"] = "2" }},
		{"unknown state", func(m map[string]any) { m["state"] = "maybe" }},
		{"updates with a failed state", func(m map[string]any) {
			m["state"] = "failed"
			m["updates"] = []any{map[string]any{
				"name": "pkg", "current_version": "1", "candidate_version": "2", "kind": "application",
			}}
		}},
		{"duplicate package", func(m map[string]any) {
			row := map[string]any{
				"name": "pkg", "architecture": "amd64", "current_version": "1",
				"candidate_version": "2", "kind": "application",
			}
			m["updates"] = []any{row, row}
		}},
		{"control character", func(m map[string]any) {
			m["detail"] = "collected\n"
		}},
		{"unknown disk with bytes", func(m map[string]any) {
			m["disk"] = map[string]any{"known": false, "free_bytes": 4, "total_bytes": 8}
		}},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			raw := valid()
			testCase.mutate(raw)
			if _, err := packages.ParsePayload(raw); err == nil {
				t.Fatal("malformed payload was accepted")
			}
		})
	}
}

func TestBuildUpgradePlanIsDeterministicAndBindsTheBatch(t *testing.T) {
	t.Parallel()

	state := stateFixture(
		update("libssl3", "amd64", "3.0.2-1", "3.0.2-2", securityRepo, true,
			domain.PackageUpdateKindLibrary),
		update("nginx", "amd64", "1.24.0-1", "1.24.0-2", "Ubuntu:24.04/noble-updates", false,
			domain.PackageUpdateKindApplication),
	)
	first, err := packages.BuildUpgradePlan(planNodeID, state, packages.UpgradeOptions{}, planNow)
	if err != nil {
		t.Fatalf("BuildUpgradePlan: %v", err)
	}
	second, err := packages.BuildUpgradePlan(planNodeID, state, packages.UpgradeOptions{}, planNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("BuildUpgradePlan second: %v", err)
	}
	if len(first.Targets) != 3 {
		t.Fatalf("targets = %d, want node plus two packages", len(first.Targets))
	}
	if first.Targets[0].Type != contract.ScopeTypeNode || first.Targets[0].ID != planNodeID {
		t.Errorf("first target = %+v, want the node", first.Targets[0])
	}
	for index := 1; index < len(first.Targets); index++ {
		if first.Targets[index].Type != contract.ScopeTypeResource {
			t.Errorf("package target %d = %+v", index, first.Targets[index])
		}
	}
	if len(first.Steps) != 1 || first.Steps[0].Operation != packages.OperationPackageUpgrade {
		t.Fatalf("steps = %+v", first.Steps)
	}
	firstHash, err := domain.HashParameters(first.Steps[0].Parameters)
	if err != nil {
		t.Fatalf("hash first: %v", err)
	}
	secondHash, err := domain.HashParameters(second.Steps[0].Parameters)
	if err != nil {
		t.Fatalf("hash second: %v", err)
	}
	if firstHash != secondHash {
		t.Errorf("parameter hashes differ: %s vs %s", firstHash, secondHash)
	}
	firstPlan := domainPlan(t, first)
	secondPlan := domainPlan(t, second)
	firstFingerprint, err := domain.PlanFingerprint(firstPlan)
	if err != nil {
		t.Fatalf("fingerprint first: %v", err)
	}
	secondFingerprint, err := domain.PlanFingerprint(secondPlan)
	if err != nil {
		t.Fatalf("fingerprint second: %v", err)
	}
	if firstFingerprint != secondFingerprint {
		t.Errorf("fingerprints differ for the same snapshot: %s vs %s", firstFingerprint, secondFingerprint)
	}

	changed := state
	changed.Updates = append([]domain.PackageUpdate(nil), state.Updates...)
	changed.Updates[0].CandidateVersion = "3.0.2-3"
	third, err := packages.BuildUpgradePlan(planNodeID, changed, packages.UpgradeOptions{}, planNow)
	if err != nil {
		t.Fatalf("BuildUpgradePlan changed: %v", err)
	}
	thirdHash, err := domain.HashParameters(third.Steps[0].Parameters)
	if err != nil {
		t.Fatalf("hash third: %v", err)
	}
	if thirdHash == firstHash {
		t.Error("a changed candidate version produced the same parameter hash")
	}
}

func TestBuildUpgradePlanMapsKernelAndRebootToImpact(t *testing.T) {
	t.Parallel()

	state := stateFixture(
		update("linux-image-6.8.0-31-generic", "amd64", "6.8.0-31.31", "6.8.0-35.35",
			"Ubuntu:24.04/noble-updates", false, domain.PackageUpdateKindKernel),
	)
	state.RebootRequired = true
	plan, err := packages.BuildUpgradePlan(planNodeID, state, packages.UpgradeOptions{}, planNow)
	if err != nil {
		t.Fatalf("BuildUpgradePlan: %v", err)
	}
	if !plan.Summary.RebootRequired || plan.Summary.KernelCount != 1 {
		t.Errorf("summary = %+v", plan.Summary)
	}
	if plan.Steps[0].Parameters[packages.ParameterRebootRequired] != true {
		t.Errorf("reboot parameter = %v", plan.Steps[0].Parameters[packages.ParameterRebootRequired])
	}
	nodeImpacted := false
	for _, impacted := range plan.Impact.DirectlyChanged {
		if impacted.Kind == contract.ResourceKindNode && impacted.ResourceID == planNodeID {
			nodeImpacted = true
		}
	}
	if !nodeImpacted {
		t.Errorf("impact = %+v, want the node recorded when a reboot is required",
			plan.Impact.DirectlyChanged)
	}
	assessment, err := domain.AssessRisk([]string{packages.OperationPackageUpgrade}, plan.Targets, plan.Impact)
	if err != nil {
		t.Fatalf("AssessRisk: %v", err)
	}
	if assessment.Risk != contract.RiskLevelHigh || !assessment.RequiresApproval {
		t.Errorf("risk = %+v, want high and approval-bound", assessment)
	}
}

func TestBuildUpgradePlanEscalatesALargeBatchThroughTargets(t *testing.T) {
	t.Parallel()

	updates := make([]domain.PackageUpdate, 0, 6)
	for index := 0; index < 6; index++ {
		updates = append(updates, update(
			"pkg-"+string(rune('a'+index)), "amd64", "1.0", "2.0", "repo", false,
			domain.PackageUpdateKindApplication))
	}
	state := stateFixture(updates...)
	plan, err := packages.BuildUpgradePlan(planNodeID, state, packages.UpgradeOptions{}, planNow)
	if err != nil {
		t.Fatalf("BuildUpgradePlan: %v", err)
	}
	assessment, err := domain.AssessRisk([]string{packages.OperationPackageUpgrade}, plan.Targets, plan.Impact)
	if err != nil {
		t.Fatalf("AssessRisk: %v", err)
	}
	if assessment.Risk != contract.RiskLevelCritical {
		t.Errorf("risk = %q, want critical for a seven-target batch", assessment.Risk)
	}
	foundManyTargets := false
	for _, reason := range assessment.Reasons {
		if reason == domain.RiskReasonManyTargets {
			foundManyTargets = true
		}
	}
	if !foundManyTargets {
		t.Errorf("reasons = %v, want many_targets", assessment.Reasons)
	}
}

func TestBuildUpgradePlanRefusesUnsupportedAndUnavailableStates(t *testing.T) {
	t.Parallel()

	state := stateFixture(update("nginx", "amd64", "1", "2", "repo", false,
		domain.PackageUpdateKindApplication))
	unsupported := state
	unsupported.Supported = false
	if _, err := packages.BuildUpgradePlan(planNodeID, unsupported, packages.UpgradeOptions{}, planNow); !errors.Is(err, packages.ErrUnsupportedDistribution) {
		t.Errorf("unsupported error = %v", err)
	}
	unavailable := state
	unavailable.State = domain.PackageAvailabilityFailed
	unavailable.Detail = "package_manager_locked"
	unavailable.Updates = nil
	if _, err := packages.BuildUpgradePlan(planNodeID, unavailable, packages.UpgradeOptions{}, planNow); !errors.Is(err, packages.ErrPackageStateUnavailable) {
		t.Errorf("unavailable error = %v", err)
	}
	noUpdates := stateFixture()
	if _, err := packages.BuildUpgradePlan(planNodeID, noUpdates, packages.UpgradeOptions{}, planNow); !errors.Is(err, packages.ErrNoUpdates) {
		t.Errorf("no updates error = %v", err)
	}
	securityOnly := stateFixture(update("nginx", "amd64", "1", "2", "repo", false,
		domain.PackageUpdateKindApplication))
	if _, err := packages.BuildUpgradePlan(planNodeID, securityOnly,
		packages.UpgradeOptions{SecurityOnly: true}, planNow); !errors.Is(err, packages.ErrNoUpdates) {
		t.Errorf("security-only error = %v", err)
	}
	if _, err := packages.BuildUpgradePlan(planNodeID, state,
		packages.UpgradeOptions{PackageNames: []string{"missing"}}, planNow); !errors.Is(err, packages.ErrUnknownPackage) {
		t.Errorf("unknown package error = %v", err)
	}
}

func TestPackageResourceIdentityIsStable(t *testing.T) {
	t.Parallel()

	first := packages.PackageResourceID(planNodeID, "nginx", "amd64")
	second := packages.PackageResourceID(planNodeID, "nginx", "amd64")
	if first != second {
		t.Errorf("resource id is not stable: %s vs %s", first, second)
	}
	otherNode := packages.PackageResourceID(domain.NodeID("22222222-2222-5222-8222-222222222222"),
		"nginx", "amd64")
	if first == otherNode {
		t.Error("the same package on two nodes has one resource id")
	}
	otherArch := packages.PackageResourceID(planNodeID, "nginx", "arm64")
	if first == otherArch {
		t.Error("the same package on two architectures has one resource id")
	}
}

func TestClassifyPackageSeparatesKernelDriverAndFirmware(t *testing.T) {
	t.Parallel()

	cases := map[string]domain.PackageUpdateKind{
		"linux-image-6.8.0-31-generic": domain.PackageUpdateKindKernel,
		"kernel-core":                  domain.PackageUpdateKindKernel,
		"nvidia-driver-550":            domain.PackageUpdateKindDriver,
		"linux-firmware":               domain.PackageUpdateKindFirmware,
		"intel-microcode":              domain.PackageUpdateKindFirmware,
		"libssl3":                      domain.PackageUpdateKindLibrary,
		"nginx":                        domain.PackageUpdateKindApplication,
	}
	for name, want := range cases {
		if got := packages.ClassifyPackage(name); got != want {
			t.Errorf("ClassifyPackage(%q) = %q, want %q", name, got, want)
		}
	}
}

// domainPlan converts the pure upgrade description into the domain plan #25 fingerprints.
func domainPlan(t *testing.T, upgrade packages.UpgradePlan) *domain.Plan {
	t.Helper()
	plan, err := domain.NewPlan("plan", upgrade.TaskType, contract.RiskLevelHigh,
		"sha256:pending", domain.Principal{Kind: contract.PrincipalKindUser, ID: "user"}, planNow)
	if err != nil {
		t.Fatalf("NewPlan: %v", err)
	}
	plan.Targets = upgrade.Targets
	plan.Impact = upgrade.Impact
	plan.RequiresApproval = true
	for _, step := range upgrade.Steps {
		hash, hashErr := domain.HashParameters(step.Parameters)
		if hashErr != nil {
			t.Fatalf("HashParameters: %v", hashErr)
		}
		names := make([]string, 0, len(step.Parameters))
		for name := range step.Parameters {
			names = append(names, name)
		}
		// The plan service sorts names; the fixture mirrors it so the canonical content matches.
		sortStrings(names)
		plan.Steps = append(plan.Steps, domain.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      step.DependsOn,
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: hash,
			ParameterNames: names,
			Reversible:     true,
		})
	}
	return plan
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
