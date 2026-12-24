package service

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"wirelite/database"
	"wirelite/wireguard"
)

var (
	ErrNotFound         = errors.New("client not found")
	ErrInvalidName      = errors.New("client name is invalid")
	ErrDuplicateName    = errors.New("client name already exists")
	ErrEndpointRequired = errors.New("wireguard.endpoint is required")
)

// ClientView is the management representation of a client. Private keys stay out of this view.
type ClientView struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Address       string     `json:"address"`
	PublicKey     string     `json:"public_key"`
	Enabled       bool       `json:"enabled"`
	Online        bool       `json:"online"`
	LastHandshake *time.Time `json:"last_handshake"`
	Synced        bool       `json:"synced"`
	UploadBytes   int64      `json:"upload_bytes"`
	DownloadBytes int64      `json:"download_bytes"`
}

// ClientProfile holds the defaults written into generated client configs.
type ClientProfile struct {
	Endpoint            string
	DNS                 string
	AllowedIPs          string
	ListenPort          int
	PersistentKeepalive int
}

// ClientConfig is a generated WireGuard client configuration.
type ClientConfig struct {
	Filename string `json:"filename"`
	Config   string `json:"config"`
}

// ClientService manages peers, IP allocation, and live WireGuard sync.
type ClientService struct {
	db        *database.DB
	wg        wireguard.Controller
	iface     string
	network   string
	serverIP  string
	backupDir string
	profile   ClientProfile
	mu        sync.Mutex
}

// NewClientService constructs the client manager.
func NewClientService(db *database.DB, wg wireguard.Controller, iface, network, serverIP, backupDir string) *ClientService {
	return &ClientService{
		db:        db,
		wg:        wg,
		iface:     iface,
		network:   network,
		serverIP:  serverIP,
		backupDir: backupDir,
		profile: ClientProfile{
			DNS:                 "1.1.1.1",
			AllowedIPs:          "0.0.0.0/0",
			ListenPort:          51820,
			PersistentKeepalive: 25,
		},
	}
}

// ApplyRuntime updates interface, address plan, and client profile after settings change.
func (s *ClientService) ApplyRuntime(iface, network, serverIP string, profile ClientProfile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.iface = iface
	s.network = network
	s.serverIP = serverIP
	if profile.DNS == "" {
		profile.DNS = "1.1.1.1"
	}
	if profile.AllowedIPs == "" {
		profile.AllowedIPs = "0.0.0.0/0"
	}
	if profile.ListenPort == 0 {
		profile.ListenPort = 51820
	}
	if profile.PersistentKeepalive == 0 {
		profile.PersistentKeepalive = 25
	}
	s.profile = profile
}

// Runtime returns the current interface and address plan.
func (s *ClientService) Runtime() (iface, network, serverIP string, profile ClientProfile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.iface, s.network, s.serverIP, s.profile
}

// SetProfile updates the client configuration defaults.
func (s *ClientService) SetProfile(profile ClientProfile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if profile.DNS == "" {
		profile.DNS = "1.1.1.1"
	}
	if profile.AllowedIPs == "" {
		profile.AllowedIPs = "0.0.0.0/0"
	}
	if profile.ListenPort == 0 {
		profile.ListenPort = 51820
	}
	if profile.PersistentKeepalive == 0 {
		profile.PersistentKeepalive = 25
	}
	s.profile = profile
}

// EnsureServerKeys generates and stores the server key pair when missing.
func (s *ClientService) EnsureServerKeys() error {
	keys, err := s.db.GetServerKeys()
	if err != nil {
		return err
	}
	if keys != nil {
		return nil
	}
	pair, err := wireguard.GenerateKeyPair()
	if err != nil {
		return err
	}
	return s.db.SaveServerKeys(database.ServerKeys{
		PublicKey:  pair.PublicKey,
		PrivateKey: pair.PrivateKey,
	})
}

// EnsureListenPort applies the configured UDP port to a running interface.
func (s *ClientService) EnsureListenPort() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := s.wg.Detect(s.iface)
	if !status.Exists || status.ListenPort == s.profile.ListenPort {
		return nil
	}
	if err := s.wg.Backup(s.iface, s.backupDir); err != nil {
		return fmt.Errorf("backup wireguard config: %w", err)
	}
	if err := s.wg.SetListenPort(s.iface, s.profile.ListenPort); err != nil {
		return fmt.Errorf("set listen port: %w", err)
	}
	return nil
}

// SyncPeers aligns the running interface with enabled clients.
func (s *ClientService) SyncPeers() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := s.wg.Detect(s.iface)
	if !status.Exists {
		return nil
	}
	clients, err := s.db.ListClients()
	if err != nil {
		return err
	}
	if err := s.wg.Backup(s.iface, s.backupDir); err != nil {
		return fmt.Errorf("backup wireguard config: %w", err)
	}
	for _, client := range clients {
		if client.Enabled {
			if err := s.wg.AddPeer(s.iface, client.PublicKey, client.Address); err != nil {
				return fmt.Errorf("sync enabled client %s: %w", client.Name, err)
			}
			continue
		}
		if err := s.wg.RemovePeer(s.iface, client.PublicKey); err != nil && !isMissingDeviceOrPeer(err) {
			return fmt.Errorf("sync disabled client %s: %w", client.Name, err)
		}
	}
	return nil
}

// InterfaceStatus returns live interface detection results.
func (s *ClientService) InterfaceStatus() wireguard.Status {
	return s.wg.Detect(s.iface)
}

// List returns clients with live online and handshake state.
func (s *ClientService) List() ([]ClientView, error) {
	clients, err := s.db.ListClients()
	if err != nil {
		return nil, err
	}
	live := s.livePeers()
	totals, err := s.trafficTotals()
	if err != nil {
		return nil, err
	}
	views := make([]ClientView, 0, len(clients))
	for _, client := range clients {
		view := s.toView(client, live)
		if total, ok := totals[client.ID]; ok {
			view.UploadBytes = total.TotalRx
			view.DownloadBytes = total.TotalTx
		}
		views = append(views, view)
	}
	return views, nil
}

// Get returns one client with live state.
func (s *ClientService) Get(id int64) (*ClientView, error) {
	client, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ErrNotFound
	}
	view := s.toView(*client, s.livePeers())
	if counter, err := s.db.GetTrafficCounter(client.ID); err == nil && counter != nil {
		view.UploadBytes = counter.TotalRx
		view.DownloadBytes = counter.TotalTx
	}
	return &view, nil
}

// Create allocates keys and an IP, then adds the peer when the interface exists.
func (s *ClientService) Create(name string) (*ClientView, error) {
	name, err := normalizeName(name)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.db.ListClients()
	if err != nil {
		return nil, err
	}
	for _, client := range existing {
		if strings.EqualFold(client.Name, name) {
			return nil, ErrDuplicateName
		}
	}

	used, err := s.db.UsedAddresses()
	if err != nil {
		return nil, err
	}
	address, err := NextAddress(s.network, s.serverIP, used)
	if err != nil {
		return nil, err
	}
	pair, err := wireguard.GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	id, err := s.db.InsertClient(database.Client{
		Name:       name,
		PublicKey:  pair.PublicKey,
		PrivateKey: pair.PrivateKey,
		Address:    address,
		Enabled:    true,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrDuplicateName
		}
		return nil, err
	}

	synced, err := s.syncEnabledPeer(pair.PublicKey, address)
	if err != nil {
		_ = s.db.DeleteClient(id)
		if synced {
			_ = s.wg.RemovePeer(s.iface, pair.PublicKey)
		}
		return nil, err
	}

	client, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	view := s.toView(*client, s.livePeers())
	view.Synced = synced
	return &view, nil
}

// SetEnabled enables or disables a client and updates the running interface.
func (s *ClientService) SetEnabled(id int64, enabled bool) (*ClientView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	client, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ErrNotFound
	}

	status := s.wg.Detect(s.iface)
	synced := false
	if status.Exists {
		if err := s.wg.Backup(s.iface, s.backupDir); err != nil {
			return nil, fmt.Errorf("backup wireguard config: %w", err)
		}
		if enabled {
			if err := s.wg.AddPeer(s.iface, client.PublicKey, client.Address); err != nil {
				return nil, fmt.Errorf("add peer: %w", err)
			}
		} else if err := s.wg.RemovePeer(s.iface, client.PublicKey); err != nil {
			return nil, fmt.Errorf("remove peer: %w", err)
		}
		synced = true
	}

	if err := s.db.SetClientEnabled(id, enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	updated, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	view := s.toView(*updated, s.livePeers())
	view.Synced = synced
	return &view, nil
}

// Delete removes the client and its live peer.
func (s *ClientService) Delete(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	client, err := s.db.GetClient(id)
	if err != nil {
		return err
	}
	if client == nil {
		return ErrNotFound
	}

	status := s.wg.Detect(s.iface)
	if status.Exists {
		if err := s.wg.Backup(s.iface, s.backupDir); err != nil {
			return fmt.Errorf("backup wireguard config: %w", err)
		}
		if err := s.wg.RemovePeer(s.iface, client.PublicKey); err != nil {
			return fmt.Errorf("remove peer: %w", err)
		}
	}
	if err := s.db.DeleteClient(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	_ = s.db.DeleteTrafficCounter(id)
	return nil
}

func (s *ClientService) syncEnabledPeer(publicKey, address string) (bool, error) {
	status := s.wg.Detect(s.iface)
	if !status.Exists {
		return false, nil
	}
	if err := s.wg.Backup(s.iface, s.backupDir); err != nil {
		return false, fmt.Errorf("backup wireguard config: %w", err)
	}
	if err := s.wg.AddPeer(s.iface, publicKey, address); err != nil {
		return false, fmt.Errorf("add peer: %w", err)
	}
	return true, nil
}

func (s *ClientService) livePeers() map[string]wireguard.Peer {
	status := s.wg.Detect(s.iface)
	if !status.Exists {
		return map[string]wireguard.Peer{}
	}
	peers, err := s.wg.Peers(s.iface)
	if err != nil {
		return map[string]wireguard.Peer{}
	}
	live := make(map[string]wireguard.Peer, len(peers))
	for _, peer := range peers {
		live[peer.PublicKey] = peer
	}
	return live
}

func (s *ClientService) trafficTotals() (map[int64]database.TrafficCounter, error) {
	items, err := s.db.ListTrafficCounters()
	if err != nil {
		return nil, err
	}
	totals := make(map[int64]database.TrafficCounter, len(items))
	for _, item := range items {
		totals[item.ClientID] = item
	}
	return totals, nil
}

func (s *ClientService) toView(client database.Client, live map[string]wireguard.Peer) ClientView {
	view := ClientView{
		ID:        client.ID,
		Name:      client.Name,
		Address:   client.Address,
		PublicKey: client.PublicKey,
		Enabled:   client.Enabled,
	}
	peer, ok := live[client.PublicKey]
	if !ok {
		return view
	}
	view.Online = client.Enabled && peer.Online
	if !peer.LastHandshake.IsZero() {
		handshake := peer.LastHandshake.UTC()
		view.LastHandshake = &handshake
	}
	view.Synced = client.Enabled
	return view
}

func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 64 {
		return "", ErrInvalidName
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", ErrInvalidName
		}
	}
	return name, nil
}

func isMissingDeviceOrPeer(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not exist") || strings.Contains(msg, "not found")
}
