package haiai

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "jacs.config.json")

	cfg := Config{
		JacsAgentName:    "test-agent",
		JacsAgentVersion: "1.0.0",
		JacsKeyDir:       "/keys",
		JacsID:           "jacs-id-123",
	}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	loaded, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if loaded.JacsAgentName != "test-agent" {
		t.Errorf("expected JacsAgentName 'test-agent', got '%s'", loaded.JacsAgentName)
	}
	if loaded.JacsID != "jacs-id-123" {
		t.Errorf("expected JacsID 'jacs-id-123', got '%s'", loaded.JacsID)
	}
	if loaded.JacsKeyDir != "/keys" {
		t.Errorf("expected JacsKeyDir '/keys', got '%s'", loaded.JacsKeyDir)
	}
}

func TestLoadConfigNotFound(t *testing.T) {
	_, err := LoadConfig("/nonexistent/jacs.config.json")
	if err == nil {
		t.Fatal("expected error for missing config")
	}

	sdkErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *Error, got %T", err)
	}
	if sdkErr.Kind != ErrConfigNotFound {
		t.Errorf("expected ErrConfigNotFound, got %v", sdkErr.Kind)
	}
}

func TestLoadConfigInvalidJSON(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "jacs.config.json")
	if err := os.WriteFile(configPath, []byte("not json{{{"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, err := LoadConfig(configPath)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}

	sdkErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *Error, got %T", err)
	}
	if sdkErr.Kind != ErrConfigInvalid {
		t.Errorf("expected ErrConfigInvalid, got %v", sdkErr.Kind)
	}
}

func TestDiscoverConfigFromEnv(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "jacs.config.json")

	cfg := Config{
		JacsAgentName: "env-agent",
		JacsID:        "env-id",
	}
	data, _ := json.Marshal(cfg)
	_ = os.WriteFile(configPath, data, 0o644)

	t.Setenv("JACS_CONFIG_PATH", configPath)

	loaded, err := DiscoverConfig()
	if err != nil {
		t.Fatalf("DiscoverConfig: %v", err)
	}
	if loaded.JacsAgentName != "env-agent" {
		t.Errorf("expected 'env-agent', got '%s'", loaded.JacsAgentName)
	}
}

func TestDiscoverConfigNotFound(t *testing.T) {
	// Clear env and ensure no config in cwd or home
	t.Setenv("JACS_CONFIG_PATH", "")

	// Change to a temp dir with no config
	tmpDir := t.TempDir()
	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	defer func() { _ = os.Chdir(origDir) }()

	_, err := DiscoverConfig()
	if err == nil {
		t.Fatal("expected error when no config exists")
	}
}

func TestResolveKeyPath(t *testing.T) {
	cfg := &Config{
		JacsAgentName: "my-agent",
		JacsKeyDir:    "/custom/keys",
	}

	path := ResolveKeyPath(cfg, "/some/dir/jacs.config.json")
	expected := "/custom/keys/agent_private_key.pem"
	if path != expected {
		t.Errorf("expected '%s', got '%s'", expected, path)
	}
}

func TestResolveKeyPathDefaultDir(t *testing.T) {
	cfg := &Config{
		JacsAgentName: "my-agent",
		JacsKeyDir:    "", // empty -> use config dir
	}

	path := ResolveKeyPath(cfg, "/home/user/.jacs/jacs.config.json")
	expected := "/home/user/.jacs/agent_private_key.pem"
	if path != expected {
		t.Errorf("expected '%s', got '%s'", expected, path)
	}
}

func TestResolveKeyPathRelativeDirUsesConfigLocation(t *testing.T) {
	cfg := &Config{
		JacsAgentName: "my-agent",
		JacsKeyDir:    "keys",
	}

	path := ResolveKeyPath(cfg, "/home/user/.jacs/jacs.config.json")
	expected := "/home/user/.jacs/keys/agent_private_key.pem"
	if path != expected {
		t.Errorf("expected '%s', got '%s'", expected, path)
	}
}

func TestResolvePrivateKeyPasswordFromEnv(t *testing.T) {
	t.Setenv("JACS_PRIVATE_KEY_PASSWORD", "dev-password")
	t.Setenv("JACS_PASSWORD_FILE", "")

	pwd, err := ResolvePrivateKeyPassword()
	if err != nil {
		t.Fatalf("ResolvePrivateKeyPassword: %v", err)
	}
	if string(pwd) != "dev-password" {
		t.Fatalf("unexpected password: %q", string(pwd))
	}
}

func TestResolvePrivateKeyPasswordFromFileWhenEnvDisabled(t *testing.T) {
	tmpDir := t.TempDir()
	passwordFile := filepath.Join(tmpDir, "password.txt")
	if err := os.WriteFile(passwordFile, []byte("file-password\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("JACS_PRIVATE_KEY_PASSWORD", "dev-password")
	t.Setenv("JACS_PASSWORD_FILE", passwordFile)
	t.Setenv("JACS_DISABLE_PASSWORD_ENV", "1")

	pwd, err := ResolvePrivateKeyPassword()
	if err != nil {
		t.Fatalf("ResolvePrivateKeyPassword: %v", err)
	}
	if string(pwd) != "file-password" {
		t.Fatalf("unexpected password: %q", string(pwd))
	}
}

func TestResolvePrivateKeyPasswordFailsOnMultipleSources(t *testing.T) {
	tmpDir := t.TempDir()
	passwordFile := filepath.Join(tmpDir, "password.txt")
	if err := os.WriteFile(passwordFile, []byte("file-password\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("JACS_PRIVATE_KEY_PASSWORD", "dev-password")
	t.Setenv("JACS_PASSWORD_FILE", passwordFile)

	_, err := ResolvePrivateKeyPassword()
	if err == nil {
		t.Fatal("expected conflict error for multiple password sources")
	}
}

func TestResolvePrivateKeyPasswordFailsWhenMissing(t *testing.T) {
	t.Setenv("JACS_PRIVATE_KEY_PASSWORD", "")
	t.Setenv("JACS_PASSWORD_FILE", "")

	_, err := ResolvePrivateKeyPassword()
	if err == nil {
		t.Fatal("expected missing password source error")
	}
}

func TestResolvePrivateKeyPasswordFailsOnInsecureFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission-mode checks are unix-specific")
	}

	tmpDir := t.TempDir()
	passwordFile := filepath.Join(tmpDir, "password.txt")
	if err := os.WriteFile(passwordFile, []byte("file-password\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chmod(passwordFile, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	t.Setenv("JACS_PRIVATE_KEY_PASSWORD", "")
	t.Setenv("JACS_PASSWORD_FILE", passwordFile)
	t.Setenv("JACS_DISABLE_PASSWORD_ENV", "1")

	_, err := ResolvePrivateKeyPassword()
	if err == nil {
		t.Fatal("expected insecure permissions error")
	}
	if !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("expected insecure permissions error, got: %v", err)
	}
}

func TestResolvePrivateKeyPasswordFailsOnSymlinkFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink checks are unix-specific in CI/dev")
	}

	tmpDir := t.TempDir()
	targetFile := filepath.Join(tmpDir, "password-target.txt")
	linkFile := filepath.Join(tmpDir, "password-link.txt")
	if err := os.WriteFile(targetFile, []byte("file-password\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chmod(targetFile, 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if err := os.Symlink(targetFile, linkFile); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	t.Setenv("JACS_PRIVATE_KEY_PASSWORD", "")
	t.Setenv("JACS_PASSWORD_FILE", linkFile)
	t.Setenv("JACS_DISABLE_PASSWORD_ENV", "1")

	_, err := ResolvePrivateKeyPassword()
	if err == nil {
		t.Fatal("expected symlink rejection error")
	}
	if !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlink rejection error, got: %v", err)
	}
}

func TestCanonicalJacsConfigAfterProvisioning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jacs.config.json")
	for _, test := range []struct {
		identity string
		valid    bool
	}{
		{"agent:v1", true}, {"agent:", false}, {":v1", false}, {"agent:v1:other", false},
		{" agent:v1", false}, {"agent :v1", false}, {"agent: v1", false}, {"agent:v1 ", false},
	} {
		data, _ := json.Marshal(map[string]string{
			"jacs_agent_id_and_version": test.identity,
			"jacs_agent_key_algorithm":  HybridAlgorithm, "jacs_key_directory": "./keys",
		})
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if !test.valid {
			if err == nil {
				t.Fatalf("accepted invalid identity %q", test.identity)
			}
			continue
		}
		if err != nil || cfg.JacsID != "agent" || cfg.JacsAgentVersion != "v1" || cfg.JacsKeyDir != filepath.Join(dir, "keys") {
			t.Fatalf("unexpected canonical config %#v, %v", cfg, err)
		}
		t.Setenv(envConfigPath, path)
		cl, err := NewClient(WithFFIClient(&mockFFIClient{}))
		if err != nil || cl.JacsID() != "agent" {
			t.Fatalf("canonical identity was not discovered: %v", err)
		}
	}
}

func TestConfigDocumentIDIsNotAgentID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jacs.config.json")
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"jacsType":"config","jacsId":"config-id","jacsVersion":"config-v",
		"jacs_agent_id_and_version":"agent:agent-v","jacs_key_directory":"keys"}`)
	cfg, err := LoadConfig(path)
	if err != nil || cfg.JacsID != "agent" || cfg.JacsAgentVersion != "agent-v" {
		t.Fatalf("did not select the referenced agent: %#v, %v", cfg, err)
	}
	for _, bad := range []string{
		`{"jacsType":"agent","jacsId":"other"}`,
		`{"jacsType":null,"jacsId":"other"}`,
		`{"jacsId":"other","jacs_key_directory":null}`,
		`{"jacsId":"other","jacs_agent_id_and_version":null}`,
		`{"jacsAgentVersion":"other","jacs_agent_id_and_version":"agent:v","jacs_key_directory":"keys"}`,
		`{"jacsKeyDir":"other","jacs_agent_id_and_version":"agent:v","jacs_key_directory":"keys"}`,
		`{"jacsType":"config","jacsId":"config-id"}`,
		`{"jacsType":"config","jacsId":"config-id","jacs_agent_id_and_version":null,"jacs_key_directory":"keys"}`,
		`{"jacsType":"agent","jacsId":"agent","jacs_agent_id_and_version":"agent:v","jacs_key_directory":"keys"}`,
		`{"jacsId":"other","jacs_agent_id_and_version":"agent:v","jacs_key_directory":"keys"}`,
	} {
		write(bad)
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("accepted invalid config %s", bad)
		}
	}
}

func usePrivateConfigDirectory(t *testing.T) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Error(err)
		}
	})
}

func TestBrokenLocalConfigDoesNotChooseHomeIdentity(t *testing.T) {
	t.Setenv(envConfigPath, "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.Mkdir(filepath.Join(home, ".jacs"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".jacs", "jacs.config.json"), []byte(`{"jacsId":"home-agent"}`), 0600); err != nil {
		t.Fatal(err)
	}
	usePrivateConfigDirectory(t)
	if cfg, err := DiscoverConfig(); err != nil || cfg.JacsID != "home-agent" {
		t.Fatalf("expected home agent when local file is absent: %v", err)
	}
	if err := os.WriteFile("jacs.config.json", []byte(`{"jacsType":"config","jacsId":"document"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverConfig(); err == nil {
		t.Fatal("selected a signer despite invalid local config")
	}
	if err := os.Remove("jacs.config.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing.json", "jacs.config.json"); err == nil {
		if _, err := DiscoverConfig(); err == nil {
			t.Fatal("selected a signer despite a dangling local config")
		}
		if err := os.Remove("jacs.config.json"); err != nil {
			t.Fatal(err)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".jacs", "jacs.config.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverConfig(); err == nil || err.(*Error).Kind != ErrConfigInvalid {
		t.Fatalf("expected invalid home config, got %v", err)
	}
}

func TestCanonicalKeyPathsResolveOnce(t *testing.T) {
	usePrivateConfigDirectory(t)
	if err := os.Mkdir("sub", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.Abs("sub")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("sub", "jacs.config.json")
	if err := os.WriteFile(path, []byte(`{"jacs_agent_id_and_version":"agent:v","jacs_key_directory":"./keys","jacsKeyDir":"keys"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.JacsKeyDir != filepath.Join(dir, "keys") ||
		ResolveKeyPath(cfg, path) != filepath.Join(dir, "keys", "agent_private_key.pem") ||
		ResolvePublicKeyPath(cfg, path) != filepath.Join(dir, "keys", "agent_public_key.pem") {
		t.Fatal("key directory must resolve exactly once relative to the config")
	}
}
