package service

import (
	"fmt"
	"net"
	"sync"

	"wirelite/config"
	"wirelite/database"
	"wirelite/wireguard"
)

// SettingsView is the editable WireGuard and client default configuration.
type SettingsView struct {
	Interface     string `json:"interface"`
	ListenPort    int    `json:"listen_port"`
	Network       string `json:"network"`
	ServerAddress string `json:"server_address"`
	Endpoint      string `json:"endpoint"`
	DNS           string `json:"dns"`
	AllowedIPs    string `json:"allowed_ips"`
}

// SettingsService reads and updates WireLite runtime settings.
type SettingsService struct {
	path    string
	cfg     *config.Config
	db      *database.DB
	clients *ClientService
	wg      wireguard.Controller
	mu      sync.Mutex
}

// NewSettingsService constructs the settings manager.
func NewSettingsService(path string, cfg *config.Config, db *database.DB, clients *ClientService, wg wireguard.Controller) *SettingsService {
	return &SettingsService{path: path, cfg: cfg, db: db, clients: clients, wg: wg}
}

// Get returns the current settings without secrets.
func (s *SettingsService) Get() SettingsView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return settingsFromConfig(s.cfg)
}

// Update validates and persists settings, backing up WireGuard first when the interface exists.
func (s *SettingsService) Update(next SettingsView) (SettingsView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	updated := *s.cfg
	updated.WireGuard.Interface = next.Interface
	updated.WireGuard.ListenPort = next.ListenPort
	updated.WireGuard.Network = next.Network
	updated.WireGuard.Endpoint = next.Endpoint
	updated.WireGuard.DNS = next.DNS
	updated.WireGuard.AllowedIPs = next.AllowedIPs
	if next.ServerAddress != "" {
		updated.WireGuard.ServerAddress = next.ServerAddress
	} else if updated.WireGuard.Network != s.cfg.WireGuard.Network {
		serverIP, err := firstHost(next.Network)
		if err != nil {
			return SettingsView{}, err
		}
		updated.WireGuard.ServerAddress = serverIP
	}
	updated.ApplyDefaults()
	if err := updated.Validate(); err != nil {
		return SettingsView{}, err
	}
	if err := s.ensureClientsFit(updated.WireGuard.Network, updated.WireGuard.ServerAddress); err != nil {
		return SettingsView{}, err
	}

	oldIface := s.cfg.WireGuard.Interface
	status := s.wg.Detect(oldIface)
	if status.Exists {
		if err := s.wg.Backup(oldIface, s.cfg.Backup.Dir); err != nil {
			return SettingsView{}, fmt.Errorf("backup wireguard config: %w", err)
		}
		if updated.WireGuard.Interface == oldIface && updated.WireGuard.ListenPort != s.cfg.WireGuard.ListenPort {
			if err := s.wg.SetListenPort(oldIface, updated.WireGuard.ListenPort); err != nil {
				return SettingsView{}, fmt.Errorf("update listen port: %w", err)
			}
		}
	}

	if err := updated.Save(s.path); err != nil {
		return SettingsView{}, err
	}
	*s.cfg = updated
	s.clients.ApplyRuntime(
		updated.WireGuard.Interface,
		updated.WireGuard.Network,
		updated.WireGuard.ServerAddress,
		ClientProfile{
			Endpoint:            updated.WireGuard.Endpoint,
			DNS:                 updated.WireGuard.DNS,
			AllowedIPs:          updated.WireGuard.AllowedIPs,
			ListenPort:          updated.WireGuard.ListenPort,
			PersistentKeepalive: updated.WireGuard.PersistentKeepalive,
		},
	)
	if err := s.clients.SyncPeers(); err != nil {
		return SettingsView{}, err
	}
	return settingsFromConfig(s.cfg), nil
}

func (s *SettingsService) ensureClientsFit(network, serverIP string) error {
	_, cidr, err := net.ParseCIDR(network)
	if err != nil {
		return fmt.Errorf("wireguard.network is invalid")
	}
	clients, err := s.db.ListClients()
	if err != nil {
		return err
	}
	for _, client := range clients {
		ip := net.ParseIP(client.Address)
		if ip == nil || !cidr.Contains(ip) || client.Address == serverIP {
			return fmt.Errorf("existing client addresses do not fit the new network")
		}
	}
	return nil
}

func settingsFromConfig(cfg *config.Config) SettingsView {
	return SettingsView{
		Interface:     cfg.WireGuard.Interface,
		ListenPort:    cfg.WireGuard.ListenPort,
		Network:       cfg.WireGuard.Network,
		ServerAddress: cfg.WireGuard.ServerAddress,
		Endpoint:      cfg.WireGuard.Endpoint,
		DNS:           cfg.WireGuard.DNS,
		AllowedIPs:    cfg.WireGuard.AllowedIPs,
	}
}

func firstHost(cidr string) (string, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("wireguard.network is invalid")
	}
	ip := network.IP.To4()
	if ip == nil {
		return "", fmt.Errorf("wireguard.network must be an IPv4 CIDR")
	}
	next := make(net.IP, 4)
	copy(next, ip)
	next[3]++
	return next.String(), nil
}
