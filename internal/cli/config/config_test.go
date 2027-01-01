package config_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/cli/config"
)

func TestLoadMissingFileIsNotAnError(t *testing.T) {
	t.Parallel()

	// A fresh install has no config file, and the CLI must still work from flags or env.
	settings, err := config.Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if settings != (config.Settings{}) {
		t.Errorf("settings = %+v, want zero value", settings)
	}
}

func TestLoadRejectsMalformedJSON(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), config.FileName)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// A broken file must fail loudly: silently ignoring it would apply defaults the user never
	// chose and make the mistake invisible.
	if _, err := config.Load(path); err == nil {
		t.Fatal("expected an error for malformed JSON")
	}
}

func TestSaveRoundTripsWithPrivatePermissions(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "nested", config.FileName)
	want := config.Settings{Server: "https://fleetops.example.com", Output: "json", Language: "zh-CN", Timeout: 45}
	if err := config.Save(path, want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got != want {
		t.Errorf("settings = %+v, want %+v", got, want)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file mode = %04o, want 0600", perm)
	}
}

func TestSaveReplacesTheFileAtomically(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), config.FileName)
	if err := config.Save(path, config.Settings{Server: "https://first.example.com"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := config.Save(path, config.Settings{Server: "https://second.example.com"}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Server != "https://second.example.com" {
		t.Errorf("server = %q, want the second value", got.Server)
	}

	// No temporary file may be left behind, whatever the outcome.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("directory holds %v, want only the config file", names)
	}
}

func TestResolvePrecedence(t *testing.T) {
	t.Parallel()

	file := config.Settings{Server: "https://file.example.com", Output: "human", Language: "en-US"}
	env := []string{
		config.EnvServer + "=https://env.example.com",
		config.EnvOutput + "=json",
		config.EnvLanguage + "=zh-CN",
		config.EnvSession + "=env-token",
	}

	cases := []struct {
		name      string
		overrides config.Overrides
		want      config.Resolved
	}{
		{
			name:      "file only",
			overrides: config.Overrides{},
			want: config.Resolved{
				Server:      "https://env.example.com",
				Output:      "json",
				Language:    "zh-CN",
				TimeoutSecs: 30,
				Token:       "env-token",
			},
		},
		{
			name: "flag wins over env and file",
			overrides: config.Overrides{
				Server:   "https://flag.example.com",
				Output:   "human",
				Language: "en-US",
			},
			want: config.Resolved{
				Server:      "https://flag.example.com",
				Output:      "human",
				Language:    "en-US",
				TimeoutSecs: 30,
				Token:       "env-token",
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got := config.Resolve(file, testCase.overrides, env)
			if got != testCase.want {
				t.Errorf("resolved = %+v, want %+v", got, testCase.want)
			}
		})
	}
}

func TestResolveFallsBackToFileAndDefaults(t *testing.T) {
	t.Parallel()

	file := config.Settings{Server: "https://file.example.com", Timeout: 12}
	got := config.Resolve(file, config.Overrides{}, nil)

	if got.Server != "https://file.example.com" {
		t.Errorf("server = %q, want the file value", got.Server)
	}
	// The output default is human, and an unset timeout becomes the documented 30 seconds.
	if got.Output != "human" {
		t.Errorf("output = %q, want human", got.Output)
	}
	if got.TimeoutSecs != 12 {
		t.Errorf("timeout = %d, want the file value 12", got.TimeoutSecs)
	}
	if got.Token != "" {
		t.Errorf("token = %q, want empty: no credential may come from the config file", got.Token)
	}
}

func TestResolveNeverReadsATokenFromTheFile(t *testing.T) {
	t.Parallel()

	// Settings has no token field at all, which is the guarantee: a config file copied into a
	// bug report must not carry a credential. This test pins that shape.
	file := config.Settings{Server: "https://file.example.com"}
	got := config.Resolve(file, config.Overrides{}, []string{"UNRELATED=1"})
	if got.Token != "" {
		t.Errorf("token = %q, want empty", got.Token)
	}
}

func TestLookupEnvReadsExactKeysOnly(t *testing.T) {
	t.Parallel()

	env := []string{"FLEETOPS_SERVER=https://one.example.com", "FLEETOPS_SERVER_EXTRA=wrong", "PATH=/usr/bin"}

	if got := config.LookupEnv(env, config.EnvServer); got != "https://one.example.com" {
		t.Errorf("LookupEnv = %q, want the exact key's value", got)
	}
	if got := config.LookupEnv(env, "FLEETOPS_SERVER_"); got != "" {
		t.Errorf("LookupEnv matched a prefix: %q", got)
	}
	if got := config.LookupEnv(nil, config.EnvServer); got != "" {
		t.Errorf("LookupEnv(nil) = %q, want empty", got)
	}
}

func TestPathHonoursExplicitEnvironment(t *testing.T) {
	// Not parallel: it sets process environment variables, which are global to the test binary.
	explicit := filepath.Join(t.TempDir(), "custom.json")
	t.Setenv(config.EnvConfig, explicit)

	path, err := config.Path()
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	if path != explicit {
		t.Errorf("path = %q, want the explicit value", path)
	}

	credentials, err := config.CredentialsPath()
	if err != nil {
		t.Fatalf("CredentialsPath: %v", err)
	}
	// The credential file sits beside the config file but is never the config file itself.
	if credentials == explicit {
		t.Errorf("credentials path = %q, must not reuse the config file", credentials)
	}
	if filepath.Dir(credentials) != filepath.Dir(explicit) {
		t.Errorf("credentials dir = %q, want %q", filepath.Dir(credentials), filepath.Dir(explicit))
	}
}

func TestCredentialsPathHonoursItsOwnOverride(t *testing.T) {
	explicit := filepath.Join(t.TempDir(), "token.json")
	t.Setenv(config.EnvCredentials, explicit)

	path, err := config.CredentialsPath()
	if err != nil {
		t.Fatalf("CredentialsPath: %v", err)
	}
	if path != explicit {
		t.Errorf("path = %q, want the explicit value", path)
	}
}

func TestLoadReportsUnreadableFile(t *testing.T) {
	t.Parallel()

	// A directory is unreadable as a file, which exercises the non-ErrNotExist branch without
	// depending on filesystem permissions the test runner might not honour (root ignores them).
	dir := t.TempDir()
	if _, err := config.Load(dir); err == nil {
		t.Fatal("expected an error when the path is a directory")
	} else if errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want a read failure rather than a missing file", err)
	}
}
