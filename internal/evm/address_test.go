package evm

import "testing"

func TestGenerateAddressHashRejectsNilPublicKey(t *testing.T) {
	if _, err := GenerateAddressHash(nil); err == nil {
		t.Fatalf("expected GenerateAddressHash to reject nil public key")
	}
}

func TestGenerateAddressFromPrivKeyRejectsNilPrivateKey(t *testing.T) {
	if _, err := GenerateAddressFromPrivKey(nil); err == nil {
		t.Fatalf("expected GenerateAddressFromPrivKey to reject nil private key")
	}
}

func TestPublicAndPrivateKeyHexRejectNil(t *testing.T) {
	if got := PublicKeyToHex(nil); got != "" {
		t.Fatalf("unexpected public key hex for nil: %q", got)
	}
	if got := PrivateKeyToHex(nil); got != "" {
		t.Fatalf("unexpected private key hex for nil: %q", got)
	}
}
