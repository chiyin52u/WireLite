package service

import (
	"fmt"
	"net"
	"strings"
	"unicode"

	"github.com/skip2/go-qrcode"
)

// GenerateConfig builds the WireGuard client configuration text.
func (s *ClientService) GenerateConfig(id int64) (*ClientConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	client, err := s.db.GetClient(id)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ErrNotFound
	}
	if strings.TrimSpace(s.profile.Endpoint) == "" {
		return nil, ErrEndpointRequired
	}

	serverPublicKey, err := s.serverPublicKey()
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + client.PrivateKey + "\n")
	b.WriteString("Address = " + client.Address + "/32\n")
	if dns := strings.TrimSpace(s.profile.DNS); dns != "" {
		b.WriteString("DNS = " + dns + "\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + serverPublicKey + "\n")
	b.WriteString("Endpoint = " + formatEndpoint(s.profile.Endpoint, s.profile.ListenPort) + "\n")
	b.WriteString("AllowedIPs = " + s.profile.AllowedIPs + "\n")
	if s.profile.PersistentKeepalive > 0 {
		b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", s.profile.PersistentKeepalive))
	}

	return &ClientConfig{
		Filename: configFilename(client.Name, client.ID),
		Config:   b.String(),
	}, nil
}

// GenerateQRCode returns a PNG QR code for the client configuration.
func (s *ClientService) GenerateQRCode(id int64) ([]byte, error) {
	cfg, err := s.GenerateConfig(id)
	if err != nil {
		return nil, err
	}
	png, err := qrcode.Encode(cfg.Config, qrcode.Medium, 256)
	if err != nil {
		return nil, fmt.Errorf("generate qr code: %w", err)
	}
	return png, nil
}

func (s *ClientService) serverPublicKey() (string, error) {
	status := s.wg.Detect(s.iface)
	if status.Exists && strings.TrimSpace(status.PublicKey) != "" {
		return status.PublicKey, nil
	}
	keys, err := s.db.GetServerKeys()
	if err != nil {
		return "", err
	}
	if keys == nil || strings.TrimSpace(keys.PublicKey) == "" {
		return "", fmt.Errorf("server public key is unavailable")
	}
	return keys.PublicKey, nil
}

func formatEndpoint(host string, port int) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func configFilename(name string, id int64) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_':
			b.WriteRune(r)
		case unicode.IsSpace(r):
			b.WriteByte('-')
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = fmt.Sprintf("client-%d", id)
	}
	return base + ".conf"
}
