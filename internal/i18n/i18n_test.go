package i18n

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/domain"
)

func TestHumanRendererRendersBothLocales(t *testing.T) {
	t.Parallel()

	info := buildinfo.Info{
		Version:   "v0.1.0",
		Commit:    "abc1234",
		BuildTime: "2026-12-12T09:00:00Z",
		GoVersion: "go1.27.5",
		GOOS:      "linux",
		GOARCH:    "amd64",
	}

	english := NewVersionRenderer("en-US")
	if got, want := english.Locale(), "en-US"; got != want {
		t.Fatalf("Locale() = %q, want %q", got, want)
	}
	englishFields := english.Fields(info)
	if len(englishFields) != 5 {
		t.Fatalf("Fields() returned %d rows, want 5", len(englishFields))
	}
	if got, want := englishFields[0].Label, "Version"; got != want {
		t.Errorf("first label = %q, want %q", got, want)
	}
	if got, want := englishFields[0].Value, "v0.1.0"; got != want {
		t.Errorf("first value = %q, want %q", got, want)
	}

	chinese := NewVersionRenderer("zh-CN")
	chineseFields := chinese.Fields(info)
	if got, want := chineseFields[0].Label, "版本"; got != want {
		t.Errorf("zh-CN first label = %q, want %q", got, want)
	}
	// The value is machine data: it must be identical in both locales.
	if got, want := chineseFields[0].Value, englishFields[0].Value; got != want {
		t.Errorf("zh-CN value = %q, want %q", got, want)
	}

	human := chinese.Human(info, "  ")
	if !bytes.Contains([]byte(human), []byte("FleetOps 构建信息")) {
		t.Errorf("Human() = %q, want it to contain the localized header", human)
	}
	if !bytes.Contains([]byte(human), []byte("  平台：linux/amd64")) {
		t.Errorf("Human() = %q, want it to contain the platform row with the indent", human)
	}
}

func TestCatalogForFallsBackToEnglish(t *testing.T) {
	t.Parallel()

	renderer := NewHumanRenderer("de-DE")
	if got, want := renderer.Locale(), domain.FallbackLocale; got != want {
		t.Errorf("Locale() = %q, want %q", got, want)
	}
	if got, want := renderer.Text(MsgVersionHeader, nil), "FleetOps build information"; got != want {
		t.Errorf("Text() = %q, want %q", got, want)
	}
}

func TestHumanRendererLeavesUnknownPlaceholdersVisible(t *testing.T) {
	t.Parallel()

	renderer := NewHumanRenderer("en-US")
	got := renderer.Text(MsgFieldRow, map[string]string{"label": "Version"})
	if got != "Version: {value}" {
		t.Errorf("Text() = %q, want the unresolved placeholder to stay visible", got)
	}
}

func TestHumanRendererFallsBackToTheMessageID(t *testing.T) {
	t.Parallel()

	renderer := NewHumanRenderer("en-US")
	if got, want := renderer.Text(MessageID("cli.unknown"), nil), "cli.unknown"; got != want {
		t.Errorf("Text() = %q, want %q", got, want)
	}
}

func TestValidateCatalogs(t *testing.T) {
	t.Parallel()

	if err := ValidateCatalogs(); err != nil {
		t.Fatalf("ValidateCatalogs: %v", err)
	}
	if len(MessageIDs()) == 0 {
		t.Fatal("MessageIDs() is empty")
	}
}

func TestWriteJSONIsLocaleIndependent(t *testing.T) {
	t.Parallel()

	info := buildinfo.Info{
		Version:   "v0.1.0",
		Commit:    "abc1234",
		BuildTime: "2026-12-12T09:00:00Z",
		GoVersion: "go1.27.5",
		GOOS:      "linux",
		GOARCH:    "amd64",
	}

	// The JSON path takes no locale, so a renderer in another language cannot influence it.
	NewVersionRenderer("zh-CN")
	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, info); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	// Snapshot: the field names and their order are the machine contract. Changing this string
	// means changing the API surface every script and release tool depends on.
	want := `{"version":"v0.1.0","commit":"abc1234","buildTime":"2026-12-12T09:00:00Z","goVersion":"go1.27.5","goos":"linux","goarch":"amd64"}` + "\n"
	if got := buffer.String(); got != want {
		t.Errorf("JSON snapshot changed:\n got: %s\nwant: %s", got, want)
	}

	var decoded map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &decoded); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v", err)
	}
	if len(decoded) != 6 {
		t.Errorf("JSON has %d fields, want 6: %v", len(decoded), decoded)
	}
}

func TestWriteJSONSortsMapKeys(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	if err := WriteJSON(&buffer, map[string]int{"b": 2, "a": 1, "c": 3}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if got, want := buffer.String(), "{\"a\":1,\"b\":2,\"c\":3}\n"; got != want {
		t.Errorf("WriteJSON(map) = %q, want %q", got, want)
	}
}

func TestWriteJSONKeepsMachineValuesAndEnumsLanguageNeutral(t *testing.T) {
	t.Parallel()

	// A payload shaped like an API response: machine identifiers, an enum value and an ID. None of
	// them may be translated, and the two renders must be byte-identical.
	payload := struct {
		ID        string `json:"id"`
		State     string `json:"state"`
		ErrorCode string `json:"errorCode"`
	}{
		ID:        "tsk_01J9Z5A1B2C3D4E5F6G7H8J9K0",
		State:     "awaiting_approval",
		ErrorCode: "state_transition_rejected",
	}

	var english, chinese bytes.Buffer
	if err := WriteJSON(&english, payload); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	NewHumanRenderer("zh-CN")
	NewVersionRenderer("zh-CN")
	if err := WriteJSON(&chinese, payload); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	want := `{"id":"tsk_01J9Z5A1B2C3D4E5F6G7H8J9K0","state":"awaiting_approval","errorCode":"state_transition_rejected"}` + "\n"
	if got := english.String(); got != want {
		t.Errorf("JSON = %s, want %s", got, want)
	}
	if english.String() != chinese.String() {
		t.Errorf("JSON differs by locale:\n en: %s\n zh: %s", english.String(), chinese.String())
	}
}

func TestCatalogsMatchTheSupportedLocaleContract(t *testing.T) {
	t.Parallel()

	// The CLI catalogs and the domain contract must advertise the same languages; otherwise the
	// API could accept a preference the terminal cannot render, or the terminal could print a
	// language the API never offers.
	supported := domain.SupportedLocales
	shipped := make([]string, 0, len(catalogs))
	for tag := range catalogs {
		shipped = append(shipped, tag)
	}
	if len(shipped) != len(supported) {
		t.Fatalf("CLI catalogs %v do not match domain.SupportedLocales %v", shipped, supported)
	}
	for _, tag := range supported {
		if _, ok := catalogs[tag]; !ok {
			t.Errorf("domain.SupportedLocales offers %q but the CLI has no catalog for it", tag)
		}
	}
	if _, ok := catalogs[fallbackCatalogLocale]; !ok {
		t.Errorf("the fallback catalog %q is missing", fallbackCatalogLocale)
	}
	if fallbackCatalogLocale != domain.FallbackLocale {
		t.Errorf("CLI fallback %q != domain fallback %q", fallbackCatalogLocale, domain.FallbackLocale)
	}
}
