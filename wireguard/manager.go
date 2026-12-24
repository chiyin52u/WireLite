package wireguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const onlineWindow = 3 * time.Minute

// Status describes whether the configured WireGuard interface is present.
type Status struct {
	Interface  string `json:"interface"`
	Exists     bool   `json:"exists"`
	PublicKey  string `json:"public_key,omitempty"`
	ListenPort int    `json:"listen_port,omitempty"`
	PeerCount  int    `json:"peer_count"`
	Error      string `json:"error,omitempty"`
}

// Peer describes a live WireGuard peer without secret material.
type Peer struct {
	PublicKey     string
	AllowedIPs    []string
	LastHandshake time.Time
	Online        bool
	ReceiveBytes  int64
	TransmitBytes int64
}

// Controller is the WireGuard control surface used by services.
type Controller interface {
	Detect(name string) Status
	Peers(name string) ([]Peer, error)
	AddPeer(name, publicKey, address string) error
	RemovePeer(name, publicKey string) error
	SetListenPort(name string, port int) error
	Backup(name, dir string) error
	Close() error
}

// Manager talks to the kernel or userspace WireGuard device through wgctrl.
type Manager struct {
	client *wgctrl.Client
}

// Open connects to the local WireGuard control interface.
func Open() (*Manager, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control: %w", err)
	}
	return &Manager{client: client}, nil
}

// Detect reports interface presence. A missing interface is not a process error.
func (m *Manager) Detect(name string) Status {
	status := Status{Interface: name}
	if m == nil || m.client == nil {
		status.Error = "wireguard control unavailable"
		return status
	}
	device, err := m.client.Device(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return status
		}
		status.Error = "unable to read wireguard interface"
		return status
	}
	status.Exists = true
	status.PublicKey = device.PublicKey.String()
	status.ListenPort = device.ListenPort
	status.PeerCount = len(device.Peers)
	return status
}

// Peers returns live peer handshake state.
func (m *Manager) Peers(name string) ([]Peer, error) {
	device, err := m.client.Device(name)
	if err != nil {
		return nil, err
	}
	peers := make([]Peer, 0, len(device.Peers))
	now := time.Now()
	for _, peer := range device.Peers {
		item := Peer{
			PublicKey:     peer.PublicKey.String(),
			LastHandshake: peer.LastHandshakeTime,
			Online:        !peer.LastHandshakeTime.IsZero() && now.Sub(peer.LastHandshakeTime) <= onlineWindow,
			ReceiveBytes:  peer.ReceiveBytes,
			TransmitBytes: peer.TransmitBytes,
		}
		for _, allowed := range peer.AllowedIPs {
			item.AllowedIPs = append(item.AllowedIPs, allowed.String())
		}
		peers = append(peers, item)
	}
	return peers, nil
}

// AddPeer installs or updates a client peer on the running interface.
func (m *Manager) AddPeer(name, publicKey, address string) error {
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid public key")
	}
	ip := net.ParseIP(address)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("invalid peer address")
	}
	allowed := net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}
	return m.client.ConfigureDevice(name, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey:         key,
			ReplaceAllowedIPs: true,
			AllowedIPs:        []net.IPNet{allowed},
		}},
	})
}

// SetListenPort updates the UDP listen port on a running interface.
func (m *Manager) SetListenPort(name string, port int) error {
	return m.client.ConfigureDevice(name, wgtypes.Config{ListenPort: &port})
}

// RemovePeer deletes a client peer from the running interface.
func (m *Manager) RemovePeer(name, publicKey string) error {
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("invalid public key")
	}
	return m.client.ConfigureDevice(name, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey: key,
			Remove:    true,
		}},
	})
}

type backupSnapshot struct {
	BackedUpAt string       `json:"backed_up_at"`
	Interface  string       `json:"interface"`
	ListenPort int          `json:"listen_port"`
	PublicKey  string       `json:"public_key"`
	Peers      []backupPeer `json:"peers"`
}

type backupPeer struct {
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips"`
}

// Backup writes a peer snapshot without private keys before a configuration change.
func (m *Manager) Backup(name, dir string) error {
	device, err := m.client.Device(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	snapshot := backupSnapshot{
		BackedUpAt: time.Now().UTC().Format(time.RFC3339),
		Interface:  device.Name,
		ListenPort: device.ListenPort,
		PublicKey:  device.PublicKey.String(),
	}
	for _, peer := range device.Peers {
		item := backupPeer{PublicKey: peer.PublicKey.String()}
		for _, allowed := range peer.AllowedIPs {
			item.AllowedIPs = append(item.AllowedIPs, allowed.String())
		}
		snapshot.Peers = append(snapshot.Peers, item)
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("encode backup: %w", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%s.json", name, time.Now().UTC().Format("20060102T150405Z")))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write backup: %w", err)
	}
	return nil
}

// Close releases the wgctrl client.
func (m *Manager) Close() error {
	if m == nil || m.client == nil {
		return nil
	}
	return m.client.Close()
}

// Unavailable is used when WireGuard control cannot be opened.
type Unavailable struct {
	Reason string
}

func (u Unavailable) Detect(name string) Status {
	return Status{Interface: name, Error: u.Reason}
}
func (u Unavailable) Peers(string) ([]Peer, error) {
	return nil, errors.New(u.Reason)
}
func (u Unavailable) AddPeer(string, string, string) error { return errors.New(u.Reason) }
func (u Unavailable) RemovePeer(string, string) error      { return errors.New(u.Reason) }
func (u Unavailable) SetListenPort(string, int) error      { return errors.New(u.Reason) }
func (u Unavailable) Backup(string, string) error          { return errors.New(u.Reason) }
func (u Unavailable) Close() error                         { return nil }
