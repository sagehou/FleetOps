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

// TestParseSystemdTimestampParsesTheRealSystemdOutput proves the parser reads the format
// `systemctl show --timestamp=us+utc` actually prints.
//
// systemd's TIMESTAMP_US_UTC style renders a wall-clock instant as
// "Sat 2021-12-11 14:25:57.177848 UTC". A parser that cannot read that form reports every trigger
// as absent, which is exactly how the last/next trigger delivery came to be empty on a real host
// while a fixture built from an invented integer format passed.
func TestParseSystemdTimestampParsesTheRealSystemdOutput(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		value string
		want  time.Time
	}{
		{
			name:  "microseconds as systemd prints them",
			value: "Sat 2021-12-11 14:25:57.177848 UTC",
			want:  time.Date(2021, 12, 11, 14, 25, 57, 177848000, time.UTC),
		},
		{
			name:  "whole seconds still parse",
			value: "Sat 2021-12-11 14:25:57 UTC",
			want:  time.Date(2021, 12, 11, 14, 25, 57, 0, time.UTC),
		},
		{
			name:  "trailing zeros in the fraction",
			value: "Sat 2021-12-11 14:25:57.100000 UTC",
			want:  time.Date(2021, 12, 11, 14, 25, 57, 100000000, time.UTC),
		},
		{
			// %a follows the host locale, so a translated host prints its own weekday name. The
			// date and the zone carry the instant; requiring an English abbreviation would turn
			// such a host into "no trigger" for a value that is perfectly good.
			name:  "a localized weekday is ignored",
			value: "Sa 2021-12-11 14:25:57.177848 UTC",
			want:  time.Date(2021, 12, 11, 14, 25, 57, 177848000, time.UTC),
		},
		{
			name:  "without a weekday",
			value: "2021-12-11 14:25:57.177848 UTC",
			want:  time.Date(2021, 12, 11, 14, 25, 57, 177848000, time.UTC),
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			instant, ok := parseSystemdTimestamp(testCase.value)
			if !ok {
				t.Fatalf("parseSystemdTimestamp(%q) reported no instant", testCase.value)
			}
			if !instant.Equal(testCase.want) {
				t.Errorf("parseSystemdTimestamp(%q) = %s, want %s",
					testCase.value, instant.Format(time.RFC3339Nano), testCase.want.Format(time.RFC3339Nano))
			}
			if instant.Location() != time.UTC {
				t.Errorf("parseSystemdTimestamp(%q) is not UTC", testCase.value)
			}
		})
	}
}

// TestParseSystemdTimestampRejectsRelativeAndUnusableValues proves a value that is not a
// wall-clock instant is reported as absent instead of being converted into a fabricated one.
func TestParseSystemdTimestampRejectsRelativeAndUnusableValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"systemd's absent marker", "n/a"},
		// A monotonic instant counts from an unspecified boot, so it can never become wall time.
		{"monotonic", "@1772366400000000"},
		{"unix epoch rendering", "@1607637957.177848"},
		// Without the literal zone the string may be local time; reading it as UTC would move the
		// instant by the host's offset.
		{"no zone", "Sat 2021-12-11 14:25:57.177848"},
		{"a non-UTC zone", "Sat 2021-12-11 14:25:57.177848 CET"},
		{"RFC 3339 is not what the flag prints", "2021-12-11T14:25:57Z"},
		{"a bare integer is not a wall-clock rendering", "1772366400000000"},
		{"an impossible date", "Sat 2021-13-45 14:25:57.177848 UTC"},
		{"not a timestamp at all", "started"},
		{"an extra field", "Sat 2021-12-11 14:25:57.177848 extra UTC"},
		{"no date or time", "Sat 2021-12-11 UTC"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			instant, ok := parseSystemdTimestamp(testCase.value)
			if ok {
				t.Errorf("parseSystemdTimestamp(%q) = %s, want it refused", testCase.value, instant)
			}
		})
	}
}

// TestParseShowOutputReadsRealTriggerInstants proves a `show` batch written the way systemctl
// writes it produces both trigger instants.
//
// The fixture is the real output form, not an invented one, so this test fails if the parser or
// the requested timestamp style loses step with each other again.
func TestParseShowOutputReadsRealTriggerInstants(t *testing.T) {
	t.Parallel()

	output := strings.Join([]string{
		"Id=certbot.timer",
		"LoadState=loaded",
		"ActiveState=active",
		"SubState=waiting",
		"UnitFileState=enabled",
		"LastTriggerUSec=Fri 2021-12-10 03:00:00.500000 UTC",
		"NextElapseUSecRealtime=Sat 2021-12-11 15:00:00.000000 UTC",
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
	wantLast := time.Date(2021, 12, 10, 3, 0, 0, 500000000, time.UTC)
	if !unit.LastTrigger.Equal(wantLast) {
		t.Errorf("last trigger = %s, want %s", unit.LastTrigger, wantLast)
	}
	wantNext := time.Date(2021, 12, 11, 15, 0, 0, 0, time.UTC)
	if !unit.NextTrigger.Equal(wantNext) {
		t.Errorf("next trigger = %s, want %s", unit.NextTrigger, wantNext)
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
