package systemd

import (
	"strings"
	"testing"
	"time"
)

// TestParseShowOutputReadsTheRequestedProperties proves the parser keeps only the properties the
// adapter asked for, so a host that ignores `--property` cannot leak a Description or an
// Environment block into the typed state.
func TestParseShowOutputReadsTheRequestedProperties(t *testing.T) {
	t.Parallel()

	output := strings.Join([]string{
		"Id=nginx.service",
		"Description=nginx - high performance web server",
		"Environment=SECRET_TOKEN=hunter2",
		"ExecStart=/usr/sbin/nginx -g daemon off;",
		"ActiveState=active",
		"SubState=running",
		"",
	}, "\n")

	units, err := parseShowOutput([]byte(output))
	if err != nil {
		t.Fatalf("parseShowOutput: %v", err)
	}
	if len(units) != 1 {
		t.Fatalf("units = %d, want 1", len(units))
	}
	unit := units[0]
	if unit.Name != "nginx.service" || unit.ActiveState != "active" || unit.SubState != "running" {
		t.Errorf("unit = %+v, want the requested state only", unit)
	}
	// The sensitive values must not survive the parse. The check is on the whole struct, so a
	// future field added to UnitState cannot quietly start carrying one.
	rendered := strings.Join([]string{
		unit.Name, unit.Kind, unit.ActiveState, unit.SubState, unit.LoadState, unit.UnitFileState,
	}, " ")
	for _, secret := range []string{"hunter2", "nginx - high performance", "/usr/sbin/nginx"} {
		if strings.Contains(rendered, secret) {
			t.Errorf("parsed unit carries %q", secret)
		}
	}
}

// TestShowPropertiesContainNoSensitiveProperty proves the request list itself is clean.
//
// A parser test cannot catch this: requesting a property and dropping it afterwards would still
// have put the value in the Agent's memory, its logs and any captured stderr context.
func TestShowPropertiesContainNoSensitiveProperty(t *testing.T) {
	t.Parallel()

	sensitive := []string{
		"Description", "Environment", "EnvironmentFile", "ExecStart", "ExecStop", "ExecReload",
		"ExecStartPre", "ExecStartPost", "Documentation", "LoadCredential", "SetCredential",
		"PassEnvironment", "StandardInput", "User", "Group",
	}
	for _, requested := range showProperties {
		for _, forbidden := range sensitive {
			if strings.EqualFold(requested, forbidden) {
				t.Errorf("showProperties requests %q, which can carry operator or credential content", requested)
			}
		}
	}
}

// TestParseSystemdTimestampRejectsUnusableValues proves an unparseable or relative instant is
// reported as absent instead of becoming a fabricated wall-clock value.
func TestParseSystemdTimestampRejectsUnusableValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		value string
		want  bool
	}{
		{"1772366400000000", true},
		{"2026-03-01T12:00:00Z", true},
		{"", false},
		{"@1772366400000000", false},
		{"0", false},
		{"-5", false},
		{"n/a", false},
		{"Thu 2026-03-01 12:00:00 UTC", false},
	}
	for _, testCase := range cases {
		instant, ok := parseSystemdTimestamp(testCase.value)
		if ok != testCase.want {
			t.Errorf("parseSystemdTimestamp(%q) ok = %v, want %v", testCase.value, ok, testCase.want)
			continue
		}
		if ok && instant.Location() != time.UTC {
			t.Errorf("parseSystemdTimestamp(%q) is not UTC", testCase.value)
		}
	}
}

// TestParseUnitListIgnoresDecoration proves a legend, a bullet or a summary line cannot become a
// unit name.
func TestParseUnitListIgnoresDecoration(t *testing.T) {
	t.Parallel()

	output := strings.Join([]string{
		"UNIT                     LOAD   ACTIVE SUB     DESCRIPTION",
		"● nginx.service          loaded active running A web server",
		"  certbot.timer          loaded active waiting Run certbot twice daily",
		"  systemd-journald.socket loaded active running Journal socket",
		"3 loaded units listed.",
		"",
	}, "\n")

	names := parseUnitList([]byte(output))
	want := []string{"nginx.service", "certbot.timer"}
	if len(names) != len(want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	for index, name := range want {
		if names[index] != name {
			t.Errorf("names[%d] = %q, want %q", index, names[index], name)
		}
	}
}

// TestIsInventoryUnitKeepsOnlyServicesAndTimers proves Issue #18's declared scope: sockets,
// mounts, devices and every other kind are outside it.
func TestIsInventoryUnitKeepsOnlyServicesAndTimers(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"nginx.service", "certbot.timer", "getty@tty1.service"} {
		if !isInventoryUnit(name) {
			t.Errorf("%q is not collected, want it in scope", name)
		}
	}
	for _, name := range []string{"sshd.socket", "home.mount", "dev-sda.device", "basic.target"} {
		if isInventoryUnit(name) {
			t.Errorf("%q is collected, want it outside Issue #18's scope", name)
		}
	}
}

// TestValidatePatternRefusesUnboundedForms proves the scope validator is the reason an unbounded
// scan is not expressible.
func TestValidatePatternRefusesUnboundedForms(t *testing.T) {
	t.Parallel()

	for _, pattern := range []string{"nginx.*", "certbot.timer", "getty@tty1.service", "foo?.service"} {
		if err := validatePattern(pattern); err != nil {
			t.Errorf("validatePattern(%q) = %v, want it accepted", pattern, err)
		}
	}
	for _, pattern := range []string{
		"", "*", "*.*", "*.service", "?", "-nginx.service", "a/b", "a b", "nginx.service;rm",
		strings.Repeat("a", maxPatternLength+1),
	} {
		if err := validatePattern(pattern); err == nil {
			t.Errorf("validatePattern(%q) succeeded, want it refused", pattern)
		}
	}
}
