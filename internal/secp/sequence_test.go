package secp

import (
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestSequentialPublicKeyGeneratorMatchesDirectDerivation(t *testing.T) {
	startBytes, err := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000001234")
	if err != nil {
		t.Fatalf("decode start key: %v", err)
	}

	gen, err := NewSequentialPublicKeyGenerator(startBytes)
	if err != nil {
		t.Fatalf("NewSequentialPublicKeyGenerator returned error: %v", err)
	}

	current := append([]byte(nil), startBytes...)
	for i := 0; i < 16; i++ {
		privKey, _ := btcec.PrivKeyFromBytes(current)
		want := privKey.PubKey().SerializeCompressed()
		got := gen.NextPublicKey().SerializeCompressed()
		if hex.EncodeToString(got) != hex.EncodeToString(want) {
			t.Fatalf("unexpected pubkey at offset %d: got %x want %x", i, got, want)
		}
		incrementKeyBytes(current)
	}
}

func incrementKeyBytes(key []byte) {
	for i := len(key) - 1; i >= 0; i-- {
		key[i]++
		if key[i] != 0 {
			return
		}
	}
}
