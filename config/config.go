package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultPath = "config.yaml"
	minPort     = 1
	maxPort     = 65535
)

var ifaceNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)

// Config is the WireLite process configuration.
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Database  DatabaseConfig  `yaml:"database"`
	Log       LogConfig       `yaml:"log"`
	Admin     AdminConfig     `yaml:"admin"`
	WireGuard WireGuardConfig `yaml:"wireguard"`
	Backup    BackupConfig    `yaml:"backup"`
}

// ServerConfig controls the HTTP management listener.
type ServerConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

// DatabaseConfig points to the SQLite file.
type DatabaseConfig struct {
	Path string `yaml:"path"`
}

// LogConfig controls process log verbosity.
type LogConfig struct {
	Level string `yaml:"level"`
}

// AdminConfig holds the management login secret.
type AdminConfig struct {
	Password string `yaml:"password"`
}

// WireGuardConfig describes the managed interface, VPN address plan, and client defaults.
type WireGuardConfig struct {
	Interface           string `yaml:"interface"`
	ListenPort          int    `yaml:"listen_port"`
	Network             string `yaml:"network"`
	ServerAddress       string `yaml:"server_address"`
	Endpoint            string `yaml:"endpoint"`
	DNS                 string `yaml:"dns"`
	AllowedIPs          string `yaml:"allowed_ips"`
	PersistentKeepalive int    `yaml:"persistent_keepalive"`
}

// BackupConfig stores WireGuard snapshots taken before peer changes.
type BackupConfig struct {
	Dir string `yaml:"dir"`
}

// Addr returns host:port for the HTTP listener.
func (c *Config) Addr() string {
	return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
}

// Default returns safe first-run settings: local-only HTTP and a local SQLite file.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Host: "127.0.0.1",
			Port: 8080,
		},
		Database: DatabaseConfig{
			Path: "data/wirelite.db",
		},
		Log: LogConfig{
			Level: "info",
		},
		WireGuard: WireGuardConfig{
			Interface:           "wg0",
			ListenPort:          51820,
			Network:             "10.8.0.0/24",
			ServerAddress:       "10.8.0.1",
			DNS:                 "1.1.1.1",
			AllowedIPs:          "0.0.0.0/0",
			PersistentKeepalive: 25,
		},
		Backup: BackupConfig{
			Dir: "data/backups",
		},
	}
}

// Load reads YAML from path, applies defaults for empty fields, and validates.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadOrCreate loads path, or writes the default config when the file is missing.
func LoadOrCreate(path string) (*Config, bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		cfg, loadErr := Load(path)
		return cfg, false, loadErr
	}
	if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("stat config %s: %w", path, err)
	}
	if err := WriteDefault(path); err != nil {
		return nil, false, err
	}
	cfg, loadErr := Load(path)
	return cfg, true, loadErr
}

// WriteDefault creates a default config file, including parent directories.
func WriteDefault(path string) error {
	return Default().Save(path)
}

// Save writes the current configuration with owner-only permissions.
func (c *Config) Save(path string) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create config directory: %w", err)
		}
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	header := []byte("# WireLite configuration. Management UI binds to localhost by default.\n")
	if err := os.WriteFile(path, append(header, data...), 0o600); err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	return nil
}

// EnsureSecrets generates an admin password when the config does not have one.
func (c *Config) EnsureSecrets() (bool, error) {
	if strings.TrimSpace(c.Admin.Password) != "" {
		return false, nil
	}
	password, err := randomPassword()
	if err != nil {
		return false, err
	}
	c.Admin.Password = password
	return true, nil
}

// ApplyDefaults fills empty fields with safe defaults.
func (c *Config) ApplyDefaults() {
	c.applyDefaults()
}

func (c *Config) applyDefaults() {
	def := Default()
	if strings.TrimSpace(c.Server.Host) == "" {
		c.Server.Host = def.Server.Host
	}
	if c.Server.Port == 0 {
		c.Server.Port = def.Server.Port
	}
	if strings.TrimSpace(c.Database.Path) == "" {
		c.Database.Path = def.Database.Path
	}
	if strings.TrimSpace(c.Log.Level) == "" {
		c.Log.Level = def.Log.Level
	}
	if strings.TrimSpace(c.WireGuard.Interface) == "" {
		c.WireGuard.Interface = def.WireGuard.Interface
	}
	if c.WireGuard.ListenPort == 0 {
		c.WireGuard.ListenPort = def.WireGuard.ListenPort
	}
	if strings.TrimSpace(c.WireGuard.Network) == "" {
		c.WireGuard.Network = def.WireGuard.Network
	}
	if strings.TrimSpace(c.WireGuard.ServerAddress) == "" {
		c.WireGuard.ServerAddress = def.WireGuard.ServerAddress
	}
	if strings.TrimSpace(c.WireGuard.DNS) == "" {
		c.WireGuard.DNS = def.WireGuard.DNS
	}
	if strings.TrimSpace(c.WireGuard.AllowedIPs) == "" {
		c.WireGuard.AllowedIPs = def.WireGuard.AllowedIPs
	}
	if c.WireGuard.PersistentKeepalive == 0 {
		c.WireGuard.PersistentKeepalive = def.WireGuard.PersistentKeepalive
	}
	if strings.TrimSpace(c.Backup.Dir) == "" {
		c.Backup.Dir = def.Backup.Dir
	}
}

// Validate checks listener, storage, and WireGuard address settings.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server.Host) == "" {
		return fmt.Errorf("server.host is required")
	}
	if c.Server.Port < minPort || c.Server.Port > maxPort {
		return fmt.Errorf("server.port must be between %d and %d", minPort, maxPort)
	}
	if strings.TrimSpace(c.Database.Path) == "" {
		return fmt.Errorf("database.path is required")
	}
	switch strings.ToLower(strings.TrimSpace(c.Log.Level)) {
	case "debug", "info", "warn", "error":
		c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	default:
		return fmt.Errorf("log.level must be debug, info, warn, or error")
	}
	if !ifaceNamePattern.MatchString(c.WireGuard.Interface) {
		return fmt.Errorf("wireguard.interface is invalid")
	}
	if c.WireGuard.ListenPort < minPort || c.WireGuard.ListenPort > maxPort {
		return fmt.Errorf("wireguard.listen_port must be between %d and %d", minPort, maxPort)
	}
	if err := validateVPNNetwork(c.WireGuard.Network, c.WireGuard.ServerAddress); err != nil {
		return err
	}
	if endpoint := strings.TrimSpace(c.WireGuard.Endpoint); endpoint != "" {
		if err := validateEndpoint(endpoint); err != nil {
			return err
		}
		c.WireGuard.Endpoint = endpoint
	}
	if err := validateDNS(c.WireGuard.DNS); err != nil {
		return err
	}
	if err := validateAllowedIPs(c.WireGuard.AllowedIPs); err != nil {
		return err
	}
	if c.WireGuard.PersistentKeepalive < 0 || c.WireGuard.PersistentKeepalive > 65535 {
		return fmt.Errorf("wireguard.persistent_keepalive is invalid")
	}
	if strings.TrimSpace(c.Backup.Dir) == "" {
		return fmt.Errorf("backup.dir is required")
	}
	return nil
}

func validateVPNNetwork(cidr, serverAddr string) error {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("wireguard.network is invalid")
	}
	if network.IP.To4() == nil {
		return fmt.Errorf("wireguard.network must be an IPv4 CIDR")
	}
	ip := net.ParseIP(serverAddr)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("wireguard.server_address is invalid")
	}
	if !network.Contains(ip) {
		return fmt.Errorf("wireguard.server_address must be inside wireguard.network")
	}
	if ip.Equal(network.IP) {
		return fmt.Errorf("wireguard.server_address cannot be the network address")
	}
	return nil
}

func validateEndpoint(endpoint string) error {
	if strings.Contains(endpoint, "://") || strings.ContainsAny(endpoint, " /\\") {
		return fmt.Errorf("wireguard.endpoint must be a host or IP without scheme or port")
	}
	if ip := net.ParseIP(endpoint); ip != nil {
		return nil
	}
	if strings.Contains(endpoint, ":") {
		return fmt.Errorf("wireguard.endpoint must be a host or IP without scheme or port")
	}
	if len(endpoint) > 253 {
		return fmt.Errorf("wireguard.endpoint is invalid")
	}
	return nil
}

func validateDNS(value string) error {
	for _, part := range strings.Split(value, ",") {
		item := strings.TrimSpace(part)
		if item == "" || net.ParseIP(item) == nil {
			return fmt.Errorf("wireguard.dns is invalid")
		}
	}
	return nil
}

func validateAllowedIPs(value string) error {
	for _, part := range strings.Split(value, ",") {
		item := strings.TrimSpace(part)
		if _, _, err := net.ParseCIDR(item); err != nil {
			return fmt.Errorf("wireguard.allowed_ips is invalid")
		}
	}
	return nil
}

func randomPassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate admin password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
