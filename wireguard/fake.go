package wireguard

import (
	"fmt"
	"os"
	"sync"
	"time"
)

// Fake is an in-memory WireGuard controller for tests.
type Fake struct {
	mu         sync.Mutex
	exists     bool
	iface      string
	peers      map[string]Peer
	backups    int
	listenPort int
}

// NewFake creates a fake controller. When exists is false, Detect reports a missing interface.
func NewFake(iface string, exists bool) *Fake {
	return &Fake{
		exists:     exists,
		iface:      iface,
		peers:      make(map[string]Peer),
		listenPort: 51820,
	}
}

func (f *Fake) Detect(name string) Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	status := Status{Interface: name, Exists: f.exists && name == f.iface}
	if status.Exists {
		status.PeerCount = len(f.peers)
		status.ListenPort = f.listenPort
		status.PublicKey = "server-public-key"
	}
	return status
}

func (f *Fake) Peers(name string) ([]Peer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists || name != f.iface {
		return nil, os.ErrNotExist
	}
	peers := make([]Peer, 0, len(f.peers))
	for _, peer := range f.peers {
		peers = append(peers, peer)
	}
	return peers, nil
}

func (f *Fake) AddPeer(name, publicKey, address string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists || name != f.iface {
		return os.ErrNotExist
	}
	f.peers[publicKey] = Peer{
		PublicKey:  publicKey,
		AllowedIPs: []string{address + "/32"},
	}
	return nil
}

func (f *Fake) RemovePeer(name, publicKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists || name != f.iface {
		return os.ErrNotExist
	}
	delete(f.peers, publicKey)
	return nil
}

func (f *Fake) SetListenPort(name string, port int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists || name != f.iface {
		return os.ErrNotExist
	}
	f.listenPort = port
	return nil
}

func (f *Fake) Backup(name, dir string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists || name != f.iface {
		return os.ErrNotExist
	}
	f.backups++
	return nil
}

func (f *Fake) Close() error { return nil }

// SetHandshake marks a fake peer as recently seen.
func (f *Fake) SetHandshake(publicKey string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	peer, ok := f.peers[publicKey]
	if !ok {
		return fmt.Errorf("peer not found")
	}
	peer.LastHandshake = at
	peer.Online = !at.IsZero() && time.Since(at) <= onlineWindow
	f.peers[publicKey] = peer
	return nil
}

// HasPeer reports whether a public key is installed.
func (f *Fake) HasPeer(publicKey string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.peers[publicKey]
	return ok
}

// BackupCount returns how many backups were taken.
func (f *Fake) BackupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.backups
}

// SetTraffic updates fake peer counters used by traffic collection tests.
func (f *Fake) SetTraffic(publicKey string, receive, transmit int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	peer, ok := f.peers[publicKey]
	if !ok {
		return fmt.Errorf("peer not found")
	}
	peer.ReceiveBytes = receive
	peer.TransmitBytes = transmit
	f.peers[publicKey] = peer
	return nil
}
