package wireguard

import "testing"

func TestGenerateKeyPair(t *testing.T) {
	pair, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if pair.PrivateKey == "" || pair.PublicKey == "" || pair.PrivateKey == pair.PublicKey {
		t.Fatalf("invalid key pair: %+v", pair)
	}
	if err := ParsePublicKey(pair.PublicKey); err != nil {
		t.Fatal(err)
	}
}
