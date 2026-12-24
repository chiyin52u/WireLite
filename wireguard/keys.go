package wireguard

import (
	"fmt"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// KeyPair is a WireGuard Curve25519 key pair encoded as base64.
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeyPair creates a WireGuard private key and its public key.
func GenerateKeyPair() (KeyPair, error) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate private key: %w", err)
	}
	return KeyPair{
		PrivateKey: privateKey.String(),
		PublicKey:  privateKey.PublicKey().String(),
	}, nil
}

// ParsePublicKey validates a base64 WireGuard public key.
func ParsePublicKey(value string) error {
	if _, err := wgtypes.ParseKey(value); err != nil {
		return fmt.Errorf("invalid public key")
	}
	return nil
}
