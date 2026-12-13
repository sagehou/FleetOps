package packages

import (
	"testing"
)

func TestParseOSReleaseReadsIDVersionAndLike(t *testing.T) {
	t.Parallel()

	distribution, err := parseOSRelease([]byte(`
NAME="Ubuntu"
ID=ubuntu
ID_LIKE="debian"
VERSION_ID="24.04"
`))
	if err != nil {
		t.Fatalf("parseOSRelease: %v", err)
	}
	if distribution.ID != "ubuntu" || distribution.Version != "24.04" {
		t.Fatalf("distribution = %+v", distribution)
	}
	if len(distribution.Like) != 1 || distribution.Like[0] != "debian" {
		t.Errorf("like = %v", distribution.Like)
	}
}

func TestParseOSReleaseRefusesAMissingID(t *testing.T) {
	t.Parallel()

	if _, err := parseOSRelease([]byte("VERSION_ID=1\n")); err == nil {
		t.Fatal("os-release without an ID was accepted")
	}
}

func TestParseAptSimulationReadsCurrentCandidateAndSecurity(t *testing.T) {
	t.Parallel()

	output := []byte(`NOTE: This is only a simulation!
Reading package lists...
Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.15 Ubuntu:24.04/noble-security [amd64])
Inst nginx [1.24.0-1] (1.24.0-2 Ubuntu:24.04/noble-updates [amd64])
Inst linux-image-6.8.0-31-generic [6.8.0-31.31] (6.8.0-35.35 Ubuntu:24.04/noble-updates [amd64])
Inst new-package (1.0 Ubuntu:24.04/noble [amd64])
Conf libssl3 (3.0.2-0ubuntu1.15 Ubuntu:24.04/noble-security [amd64])
`)
	updates, truncated, err := parseAptSimulation(output, 10)
	if err != nil {
		t.Fatalf("parseAptSimulation: %v", err)
	}
	if truncated {
		t.Error("a three-row answer was reported as truncated")
	}
	if len(updates) != 3 {
		t.Fatalf("updates = %d, want three installed upgrades", len(updates))
	}
	byName := make(map[string]struct {
		current, candidate, repository, architecture string
		security                                     bool
	})
	for _, update := range updates {
		byName[update.Name] = struct {
			current, candidate, repository, architecture string
			security                                     bool
		}{update.CurrentVersion, update.CandidateVersion, update.Repository, update.Architecture, update.Security}
	}
	ssl := byName["libssl3"]
	if ssl.current != "3.0.2-0ubuntu1.10" || ssl.candidate != "3.0.2-0ubuntu1.15" {
		t.Errorf("libssl3 = %+v", ssl)
	}
	if !ssl.security || ssl.repository != "Ubuntu:24.04/noble-security" || ssl.architecture != "amd64" {
		t.Errorf("libssl3 security/repo/arch = %+v", ssl)
	}
	if byName["nginx"].security {
		t.Error("an updates-suite package was classified as security")
	}
}

func TestParseAptSimulationRejectsMalformedAndDuplicateRows(t *testing.T) {
	t.Parallel()

	if _, _, err := parseAptSimulation([]byte("Inst pkg [1] broken\n"), 10); err == nil {
		t.Fatal("a malformed Inst row was accepted")
	}
	duplicate := []byte(`Inst pkg [1] (2 repo [amd64])
Inst pkg [1] (3 repo [amd64])
`)
	if _, _, err := parseAptSimulation(duplicate, 10); err == nil {
		t.Fatal("a duplicate package was accepted")
	}
}

func TestParseDNFCheckUpdateReadsCandidateAndRepository(t *testing.T) {
	t.Parallel()

	output := []byte(`Last metadata expiration check: 0:12:34 ago on Tue 01 Apr 2026.
kernel.x86_64                 5.14.0-362.8.1.el9_3     baseos
openssl.x86_64                1:3.0.7-27.el9            baseos
python3.noarch                3.9.18-3.el9_3            appstream
Obsoleting Packages
oldpkg.x86_64                 1.0-1                     baseos
`)
	updates, truncated, err := parseDNFCheckUpdate(output, 10)
	if err != nil {
		t.Fatalf("parseDNFCheckUpdate: %v", err)
	}
	if truncated {
		t.Error("a four-row answer was reported as truncated")
	}
	if len(updates) != 4 {
		t.Fatalf("updates = %d, want four candidate rows", len(updates))
	}
	first := updates[0]
	if first.Name != "kernel" || first.Architecture != "x86_64" ||
		first.CandidateVersion != "5.14.0-362.8.1.el9_3" || first.Repository != "baseos" {
		t.Errorf("first update = %+v", first)
	}
}

func TestParseDNFCheckUpdateRejectsADuplicatePackage(t *testing.T) {
	t.Parallel()

	output := []byte(`pkg.x86_64 1.0 repo
pkg.x86_64 2.0 repo
`)
	if _, _, err := parseDNFCheckUpdate(output, 10); err == nil {
		t.Fatal("a duplicate dnf package was accepted")
	}
}

func TestParseRPMInstalledFillsTheCurrentVersion(t *testing.T) {
	t.Parallel()

	output := []byte("kernel\t(none):5.14.0-362.8.1.el9_3\tx86_64\n" +
		"openssl\t1:3.0.7-27.el9\tx86_64\n" +
		"python3\t0:3.9.18-3.el9_3\tnoarch\n")
	installed := parseRPMInstalled(output)
	if installed["kernel\x00x86_64"] != "5.14.0-362.8.1.el9_3" {
		t.Errorf("kernel = %q", installed["kernel\x00x86_64"])
	}
	if installed["openssl\x00x86_64"] != "1:3.0.7-27.el9" {
		t.Errorf("openssl = %q", installed["openssl\x00x86_64"])
	}
	if installed["python3\x00noarch"] != "3.9.18-3.el9_3" {
		t.Errorf("python3 = %q", installed["python3\x00noarch"])
	}
}

func TestParseDNFUpdateInfoReadsOnlySecurityAdvisories(t *testing.T) {
	t.Parallel()

	output := []byte(`RHSA-2026:1234 security kernel-5.14.0-362.8.1.el9_3.x86_64
RHBA-2026:1235 bugfix openssl-3.0.7-27.el9.x86_64
RHSA-2026:1236 Security python3-3.9.18-3.el9_3.noarch
`)
	security := parseDNFUpdateInfo(output)
	if len(security) != 2 {
		t.Fatalf("security advisories = %v", security)
	}
	if !advisoryMatches("kernel", security) {
		t.Error("kernel advisory was not matched")
	}
	if !advisoryMatches("python3", security) {
		t.Error("python3 advisory was not matched")
	}
	if advisoryMatches("openssl", security) {
		t.Error("a bugfix advisory was treated as security")
	}
}
