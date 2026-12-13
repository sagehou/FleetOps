package systemd

import (
	"bufio"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// showProperties is the complete property set the adapter requests.
//
// It is a closed list, not a filter applied after the fact: `systemctl show` prints every
// property it knows unless it is told which ones to print, so requesting a fixed set is
// what keeps a unit Description, Environment or ExecStart command line out of the Agent's
// memory in the first place. A test asserts this list contains no sensitive property.
var showProperties = []string{
	"Id",
	"LoadState",
	"ActiveState",
	"SubState",
	"UnitFileState",
	// Wall-clock activation history and the timer schedule. Names match systemd's own
	// properties; a missing one is simply not reported.
	//
	// The monotonic variants are deliberately absent. A monotonic instant counts from an
	// unspecified boot, so it can never become a wall-clock time, and requesting it would only
	// invite a value that looks like a timestamp and is not one.
	"ActiveEnterTimestamp",
	"ExecMainStartTimestamp",
	"LastTriggerUSec",
	"NextElapseUSecRealtime",
}

// showRecord is one unit's parsed `show` block.
//
// systemd separates records with an empty line, so a batch call is parseable without
// relying on the argument order. Every field is optional: a property the host does not
// implement is simply absent rather than an error.
type showRecord map[string]string

// parseShowOutput parses a `systemctl show` batch into typed unit state.
//
// The parser is deliberately strict about shape and lenient about content. A malformed
// record (a unit with no Id, a duplicate Id) is an error, because silently dropping it
// would make a broken query look like a host with fewer units. An unknown value in a known
// property is preserved as reported: the adapter reports what systemd says, it does not
// invent a category for it.
func parseShowOutput(output []byte) ([]adapters.UnitState, error) {
	records, err := splitShowRecords(output)
	if err != nil {
		return nil, err
	}
	units := make([]adapters.UnitState, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for index, record := range records {
		name := strings.TrimSpace(record["Id"])
		if name == "" {
			return nil, fmt.Errorf("show record %d has no Id", index+1)
		}
		if err := validateUnitName(name); err != nil {
			return nil, fmt.Errorf("show record %d: %w", index+1, err)
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, fmt.Errorf("show record %d repeats unit %q", index+1, name)
		}
		seen[name] = struct{}{}

		unit := adapters.UnitState{
			Name:          name,
			Kind:          unitKind(name),
			ActiveState:   normalizeProperty(record["ActiveState"]),
			SubState:      normalizeProperty(record["SubState"]),
			LoadState:     normalizeProperty(record["LoadState"]),
			UnitFileState: normalizeProperty(record["UnitFileState"]),
		}
		unit.LastTrigger = firstTimestamp(record,
			"LastTriggerUSec", "ExecMainStartTimestamp", "ActiveEnterTimestamp")
		unit.NextTrigger = firstTimestamp(record, "NextElapseUSecRealtime")
		units = append(units, unit)
	}
	return units, nil
}

// splitShowRecords splits a batch into per-unit property maps.
//
// A `show` batch repeats properties, so the record boundary is the only thing that
// identifies a unit; the parser therefore refuses a stream that does not end cleanly
// instead of guessing where one record stopped and the next began.
func splitShowRecords(output []byte) ([]showRecord, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	// A single property line is short, but a hostile stream could still be one very long
	// line; the bound keeps the scanner from allocating without limit.
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)

	var records []showRecord
	current := showRecord{}
	flush := func() {
		if len(current) > 0 {
			records = append(records, current)
			current = showRecord{}
		}
	}
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(text) == "" {
			flush()
			continue
		}
		key, value, found := strings.Cut(text, "=")
		if !found {
			return nil, fmt.Errorf("show line %d is not a key=value property", line)
		}
		if key == "" {
			return nil, fmt.Errorf("show line %d has an empty property name", line)
		}
		if _, duplicate := current[key]; duplicate {
			return nil, fmt.Errorf("show line %d repeats property %q in one record", line, key)
		}
		// Only the requested properties are retained. Anything else is data the adapter did
		// not ask for, so it is dropped rather than stored.
		if _, wanted := requestedProperties[key]; wanted {
			current[key] = value
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read show output: %w", err)
	}
	flush()
	return records, nil
}

// requestedProperties is the membership set of showProperties.
var requestedProperties = func() map[string]struct{} {
	set := make(map[string]struct{}, len(showProperties))
	for _, property := range showProperties {
		set[property] = struct{}{}
	}
	return set
}()

// parseUnitList reads `systemctl list-units --no-legend --plain` output.
//
// Both the classic and the newer column layouts are accepted: the unit name is always the
// first column, and the remaining columns are state and description text the adapter never
// uses. A line that starts with a bullet or a legend header is skipped, so a locale or a
// version that adds decoration cannot turn prose into a unit name.
func parseUnitList(output []byte) []string {
	names := make([]string, 0, 16)
	seen := make(map[string]struct{}, 16)
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "●"))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		// A header line ("UNIT LOAD ACTIVE SUB DESCRIPTION") and a summary line ("3 loaded
		// units listed") both start with a word that is not a unit name, which
		// validateUnitName rejects. That is the filter rather than a positional guess.
		if err := validateUnitName(name); err != nil {
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names
}

// normalizeProperty trims a reported property value.
//
// systemd reports an absent string property as the empty value, which is preserved: an
// empty UnitFileState means "not installed/enabled state unknown" in systemd's own
// vocabulary, and inventing "disabled" for it would be a false claim.
func normalizeProperty(value string) string {
	return strings.TrimSpace(value)
}

// firstTimestamp returns the first parseable instant among the named properties.
//
// The fallback chain matters because a Service and a Timer report different properties for
// "when did this last run"; asking for both and taking the first that parses keeps the
// caller from having to know which kind it holds.
func firstTimestamp(record showRecord, properties ...string) time.Time {
	for _, property := range properties {
		value := strings.TrimSpace(record[property])
		if value == "" {
			continue
		}
		if instant, ok := parseSystemdTimestamp(value); ok {
			return instant
		}
	}
	return time.Time{}
}

// parseSystemdTimestamp parses one wall-clock property value.
//
// systemd's `us+utc` style is TIMESTAMP_US_UTC: it formats the instant through strftime as
// "%a %Y-%m-%d %H:%M:%S", appends the microseconds and the literal zone, so a real value is
//
//	Sat 2021-12-11 14:25:57.177848 UTC
//
// anything else is refused rather than guessed. Three refusals matter:
//
//   - a value without the literal UTC suffix was not printed by the call this adapter makes. A
//     local-time string must never be read as if its wall clock were UTC, because that silently
//     moves the instant by the host's offset.
//   - `n/a` is what systemd prints for a value the unit does not have.
//   - a monotonic instant is relative to an unspecified boot. It is reported as absent instead of
//     being converted, because converting it would need the boot time and would fabricate a
//     realtime value the host never reported.
//
// The weekday is dropped rather than matched: %a follows the host locale, so requiring an English
// abbreviation would turn a translated host into "no trigger" for a value that is perfectly good.
func parseSystemdTimestamp(value string) (time.Time, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || trimmed == "n/a" {
		return time.Time{}, false
	}
	// systemd marks a monotonic (or unix-epoch) rendering with a leading '@'.
	if strings.HasPrefix(trimmed, "@") {
		return time.Time{}, false
	}
	const zone = " UTC"
	if !strings.HasSuffix(trimmed, zone) {
		return time.Time{}, false
	}
	fields := strings.Fields(strings.TrimSuffix(trimmed, zone))
	// "[Day] YYYY-MM-DD HH:MM:SS[.ffffff]": the optional leading field is the weekday.
	switch len(fields) {
	case 2:
		trimmed = fields[0] + " " + fields[1]
	case 3:
		trimmed = fields[1] + " " + fields[2]
	default:
		return time.Time{}, false
	}
	// The fraction is optional, and time.Parse also accepts one for a seconds layout that does not
	// spell it out; both layouts are tried so the behaviour does not rest on that subtlety.
	for _, layout := range []string{"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05"} {
		if instant, err := time.ParseInLocation(layout, trimmed, time.UTC); err == nil {
			return instant.UTC(), true
		}
	}
	return time.Time{}, false
}
