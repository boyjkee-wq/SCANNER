package btc

import "testing"

func TestGenerateAddressHashesRejectsNilPublicKey(t *testing.T) {
	if _, err := GenerateAddressHashes(nil); err == nil {
		t.Fatalf("expected GenerateAddressHashes to reject nil public key")
	}
}

func TestPublicKeyToHexRejectsNil(t *testing.T) {
	if got := PublicKeyToHex(nil); got != "" {
		t.Fatalf("unexpected public key hex for nil: %q", got)
	}
}
