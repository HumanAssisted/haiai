package haiai

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	envConfigPath          = "JACS_CONFIG_PATH"
	envPrivateKeyPassword  = "JACS_PRIVATE_KEY_PASSWORD"
	envPasswordFile        = "JACS_PASSWORD_FILE"
	envDisablePasswordEnv  = "JACS_DISABLE_PASSWORD_ENV"
	envDisablePasswordFile = "JACS_DISABLE_PASSWORD_FILE"
)

// Config holds JACS agent configuration loaded from jacs.config.json.
type Config struct {
	JacsAgentName    string `json:"jacsAgentName"`
	JacsAgentVersion string `json:"jacsAgentVersion"`
	JacsKeyDir       string `json:"jacsKeyDir"`
	JacsID           string `json:"jacsId"`
	Description      string `json:"description,omitempty"`
}

// LoadConfig loads a JACS config from the given path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// A dangling link is a broken choice of identity, not an absent one.
			if _, linkErr := os.Lstat(path); !os.IsNotExist(linkErr) {
				return nil, wrapError(ErrConfigInvalid, err, "broken config path: %s", path)
			}
			return nil, newError(ErrConfigNotFound, "config file not found: %s", path)
		}
		return nil, wrapError(ErrConfigInvalid, err, "failed to read config: %s", path)
	}

	// RawMessage distinguishes a missing canonical field from an explicit
	// null. Only configs without any canonical fields use the legacy format.
	var record struct {
		Config
		DocType  json.RawMessage `json:"jacsType"`
		Identity json.RawMessage `json:"jacs_agent_id_and_version"`
		KeyDir   json.RawMessage `json:"jacs_key_directory"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, wrapError(ErrConfigInvalid, err, "failed to parse config: %s", path)
	}
	cfg := record.Config
	if record.DocType == nil && record.Identity == nil && record.KeyDir == nil {
		return &cfg, nil
	}

	// A signed config's own jacsId and jacsVersion identify the document.
	// Only jacs_agent_id_and_version identifies the signer.
	var docType, identity, keyDir string
	if record.DocType != nil && (json.Unmarshal(record.DocType, &docType) != nil || docType != "config") {
		return nil, newError(ErrConfigInvalid, "expected a JACS config document")
	}
	if json.Unmarshal(record.Identity, &identity) != nil || json.Unmarshal(record.KeyDir, &keyDir) != nil ||
		strings.TrimSpace(keyDir) == "" {
		return nil, newError(ErrConfigInvalid, "missing canonical JACS identity or key directory")
	}
	id, version, ok := strings.Cut(identity, ":")
	if !ok || strings.Contains(version, ":") || id == "" || version == "" ||
		strings.TrimSpace(id) != id || strings.TrimSpace(version) != version ||
		(docType == "" && cfg.JacsID != "" && cfg.JacsID != id) ||
		(cfg.JacsAgentVersion != "" && cfg.JacsAgentVersion != version) {
		return nil, newError(ErrConfigInvalid, "invalid or conflicting canonical JACS identity")
	}

	// Resolve once, even if the config path itself is relative.
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, wrapError(ErrConfigInvalid, err, "failed to resolve config path")
	}
	resolve := func(dir string) string {
		if filepath.IsAbs(dir) {
			return filepath.Clean(dir)
		}
		return filepath.Join(filepath.Dir(absolutePath), dir)
	}
	if cfg.JacsKeyDir != "" && resolve(cfg.JacsKeyDir) != resolve(keyDir) {
		return nil, newError(ErrConfigInvalid, "conflicting JACS key directories")
	}
	cfg.JacsID, cfg.JacsAgentVersion, cfg.JacsKeyDir = id, version, resolve(keyDir)
	return &cfg, nil
}

// DiscoverConfig searches for jacs.config.json using the following precedence:
//  1. JACS_CONFIG_PATH environment variable
//  2. ./jacs.config.json (current directory)
//  3. ~/.jacs/jacs.config.json (home directory)
func DiscoverConfig() (*Config, error) {
	cfg, _, err := discoverConfigWithPath()
	return cfg, err
}

// discoverConfigWithPath is DiscoverConfig plus the resolved config file path.
// The returned path is absolute when possible.
func discoverConfigWithPath() (*Config, string, error) {
	// 1. Environment variable
	if envPath := os.Getenv(envConfigPath); envPath != "" {
		cfg, err := LoadConfig(envPath)
		if err != nil {
			return nil, "", err
		}
		return cfg, absPathOrOriginal(envPath), nil
	}

	// 2. Current directory
	const localPath = "jacs.config.json"
	cfg, err := LoadConfig(localPath)
	if err == nil {
		return cfg, absPathOrOriginal(localPath), nil
	}
	// A broken local identity must never select another signer from home.
	if e, ok := err.(*Error); !ok || e.Kind != ErrConfigNotFound {
		return nil, "", err
	}

	// 3. Home directory
	home, err := os.UserHomeDir()
	if err == nil {
		homePath := filepath.Join(home, ".jacs", "jacs.config.json")
		cfg, err := LoadConfig(homePath)
		if err == nil {
			return cfg, absPathOrOriginal(homePath), nil
		}
		if e, ok := err.(*Error); !ok || e.Kind != ErrConfigNotFound {
			return nil, "", err
		}
	}

	return nil, "", newError(ErrConfigNotFound,
		"jacs.config.json not found. Set JACS_CONFIG_PATH or place it in . or ~/.jacs/")
}

func absPathOrOriginal(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return abs
}

func isSourceDisabled(flagName string) bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(flagName)))
	switch value {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func trimTrailingNewlines(value string) string {
	return strings.TrimRight(value, "\r\n")
}

func readPasswordFileStrict(passwordFile string) (string, error) {
	info, err := os.Lstat(passwordFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", newError(ErrConfigInvalid, "%s does not exist: %s", envPasswordFile, passwordFile)
		}
		return "", wrapError(ErrConfigInvalid, err, "failed to read %s: %s", envPasswordFile, passwordFile)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return "", newError(ErrConfigInvalid, "%s must not be a symlink: %s", envPasswordFile, passwordFile)
	}

	if !info.Mode().IsRegular() {
		return "", newError(ErrConfigInvalid, "%s must be a regular file: %s", envPasswordFile, passwordFile)
	}

	if runtime.GOOS != "windows" {
		mode := info.Mode().Perm()
		if mode&0o077 != 0 {
			return "", newError(
				ErrConfigInvalid,
				"%s has insecure permissions (%o): %s; restrict to owner-only (for example: chmod 600 /path/to/password.txt)",
				envPasswordFile,
				mode,
				passwordFile,
			)
		}
	}

	data, err := os.ReadFile(passwordFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", newError(ErrConfigInvalid, "%s does not exist: %s", envPasswordFile, passwordFile)
		}
		return "", wrapError(ErrConfigInvalid, err, "failed to read %s: %s", envPasswordFile, passwordFile)
	}

	password := trimTrailingNewlines(string(data))
	if password == "" {
		return "", newError(ErrConfigInvalid, "%s is empty: %s", envPasswordFile, passwordFile)
	}

	return password, nil
}

// ResolvePrivateKeyPassword resolves the local private-key password from
// configured secret sources.
//
// Exactly one source must be configured after source filters are applied.
// Sources:
//   - JACS_PRIVATE_KEY_PASSWORD (developer default)
//   - JACS_PASSWORD_FILE
//
// Optional source disable flags:
//   - JACS_DISABLE_PASSWORD_ENV=1
//   - JACS_DISABLE_PASSWORD_FILE=1
func ResolvePrivateKeyPassword() ([]byte, error) {
	envEnabled := !isSourceDisabled(envDisablePasswordEnv)
	fileEnabled := !isSourceDisabled(envDisablePasswordFile)

	envPassword := os.Getenv(envPrivateKeyPassword)
	passwordFile := os.Getenv(envPasswordFile)

	configured := make([]string, 0, 2)
	if envEnabled && envPassword != "" {
		configured = append(configured, envPrivateKeyPassword)
	}
	if fileEnabled && passwordFile != "" {
		configured = append(configured, envPasswordFile)
	}

	if len(configured) > 1 {
		return nil, newError(
			ErrConfigInvalid,
			"multiple password sources configured: %s; configure exactly one",
			strings.Join(configured, ", "),
		)
	}

	if len(configured) == 0 {
		return nil, newError(
			ErrConfigInvalid,
			"private key password required: configure exactly one of %s or %s",
			envPrivateKeyPassword,
			envPasswordFile,
		)
	}

	if configured[0] == envPrivateKeyPassword {
		return []byte(envPassword), nil
	}

	password, err := readPasswordFileStrict(passwordFile)
	if err != nil {
		return nil, err
	}

	return []byte(password), nil
}

// ResolveKeyPath resolves a private key file path relative to the config's key directory.
// If jacsKeyDir is empty, it defaults to the directory containing the config file.
//
// Searches in priority order for cross-SDK compatibility:
//  1. agent_private_key.pem (standard, matches Python SDK)
//  2. {agentName}.private.pem (legacy Go naming)
//  3. private_key.pem (legacy short name)
func ResolveKeyPath(cfg *Config, configPath string) string {
	keyDir := cfg.JacsKeyDir
	configDir := filepath.Dir(configPath)
	if keyDir == "" {
		keyDir = configDir
	} else if !filepath.IsAbs(keyDir) {
		keyDir = filepath.Join(configDir, keyDir)
	}

	candidates := []string{
		filepath.Join(keyDir, "agent_private_key.pem"),
		filepath.Join(keyDir, fmt.Sprintf("%s.private.pem", cfg.JacsAgentName)),
		filepath.Join(keyDir, "private_key.pem"),
	}

	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	// Default to standard name (will error at load time if missing)
	return candidates[0]
}

// ResolvePublicKeyPath resolves a public key file path with the same search
// priority as ResolveKeyPath.
func ResolvePublicKeyPath(cfg *Config, configPath string) string {
	keyDir := cfg.JacsKeyDir
	configDir := filepath.Dir(configPath)
	if keyDir == "" {
		keyDir = configDir
	} else if !filepath.IsAbs(keyDir) {
		keyDir = filepath.Join(configDir, keyDir)
	}

	candidates := []string{
		filepath.Join(keyDir, "agent_public_key.pem"),
		filepath.Join(keyDir, fmt.Sprintf("%s.public.pem", cfg.JacsAgentName)),
		filepath.Join(keyDir, "public_key.pem"),
	}

	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	return candidates[0]
}
