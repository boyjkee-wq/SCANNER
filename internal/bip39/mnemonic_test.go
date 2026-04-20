package bip39

import (
	"encoding/hex"
	"testing"
)

func TestEntropyToMnemonicUsesBIP39Checksum(t *testing.T) {
	entropy, err := hex.DecodeString("00000000000000000000000000000000")
	if err != nil {
		t.Fatalf("DecodeString returned error: %v", err)
	}

	mnemonic, err := EntropyToMnemonic(entropy)
	if err != nil {
		t.Fatalf("EntropyToMnemonic returned error: %v", err)
	}

	const want = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	if mnemonic != want {
		t.Fatalf("unexpected mnemonic:\n got: %s\nwant: %s", mnemonic, want)
	}
}

func TestValidateMnemonicChecksChecksum(t *testing.T) {
	const valid = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	if err := ValidateMnemonic(valid); err != nil {
		t.Fatalf("ValidateMnemonic returned error for valid mnemonic: %v", err)
	}

	const invalidChecksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	if err := ValidateMnemonic(invalidChecksum); err != ErrInvalidChecksum {
		t.Fatalf("unexpected error for invalid checksum: got %v want %v", err, ErrInvalidChecksum)
	}
}

func TestValidateMnemonicRejectsNineWords(t *testing.T) {
	if err := ValidateMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon"); err != ErrInvalidWordCount {
		t.Fatalf("unexpected error: got %v want %v", err, ErrInvalidWordCount)
	}
}

func TestParseMnemonicReturnsEntropy(t *testing.T) {
	const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	parsed, err := ParseMnemonic(mnemonic)
	if err != nil {
		t.Fatalf("ParseMnemonic returned error: %v", err)
	}

	if got := hex.EncodeToString(parsed.Entropy); got != "00000000000000000000000000000000" {
		t.Fatalf("unexpected entropy: %s", got)
	}
}

func TestEntropyMnemonicRoundTripForSupportedWordCounts(t *testing.T) {
	cases := []int{128, 160, 192, 224, 256}

	for _, bits := range cases {
		entropy := make([]byte, bits/8)
		for i := range entropy {
			entropy[i] = byte(i)
		}

		mnemonic, err := EntropyToMnemonic(entropy)
		if err != nil {
			t.Fatalf("EntropyToMnemonic(%d) returned error: %v", bits, err)
		}
		if err := ValidateMnemonic(mnemonic); err != nil {
			t.Fatalf("ValidateMnemonic(%d) returned error: %v", bits, err)
		}
		parsed, err := ParseMnemonic(mnemonic)
		if err != nil {
			t.Fatalf("ParseMnemonic(%d) returned error: %v", bits, err)
		}
		if string(parsed.Entropy) != string(entropy) {
			t.Fatalf("entropy roundtrip failed for %d bits", bits)
		}
	}
}

func TestValidateMnemonicRejectsInvalidWord(t *testing.T) {
	const invalidWord = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
	if err := ValidateMnemonic(invalidWord); err == nil {
		t.Fatalf("expected invalid word error")
	}
}
