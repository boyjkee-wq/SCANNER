package targets

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcutil"

	"crypto-audit/internal/btc"
)

func TestLoadBTCRIPEMD160Bin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.bin")

	hashA := [20]byte{1, 2, 3}
	hashB := [20]byte{4, 5, 6}
	if err := os.WriteFile(path, append(hashA[:], hashB[:]...), 0o644); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}

	store := NewTargetStore()
	if err := store.LoadAddressesFromFile(path); err != nil {
		t.Fatalf("LoadAddressesFromFile returned error: %v", err)
	}

	if store.Hash160TargetCount() != 2 {
		t.Fatalf("unexpected hash160 target count: %d", store.Hash160TargetCount())
	}
	if !store.CheckBTCPubKeyHash(hashA) {
		t.Fatalf("expected pubkey hash match for hashA")
	}
	if !store.CheckBTCScriptHash(hashB) {
		t.Fatalf("expected script hash match for hashB")
	}
}

func TestLoadAddressesFromFileSupportsBTCTextHash160AndEVMText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")

	const p2pkh = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
	const p2sh = "3HkzTaFbEMWeJPLyNCNhPyGfZsVLDwdD3G"
	const evm = "0x030821f53C79461511bCf64367eCc9D013060408"
	const hash160 = "00112233445566778899aabbccddeeff00112233"

	content := p2pkh + "\n" + p2sh + "\n" + evm + "\n" + hash160 + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}

	store := NewTargetStore()
	if err := store.LoadAddressesFromFile(path); err != nil {
		t.Fatalf("LoadAddressesFromFile returned error: %v", err)
	}

	pubKeyAddr, err := btcutil.DecodeAddress(p2pkh, btc.MainNetParams())
	if err != nil {
		t.Fatalf("DecodeAddress returned error for p2pkh: %v", err)
	}
	var pubKeyHash [20]byte
	copy(pubKeyHash[:], pubKeyAddr.ScriptAddress())
	if !store.CheckBTCPubKeyHash(pubKeyHash) {
		t.Fatalf("expected pubkey hash target to match decoded p2pkh address")
	}

	scriptAddr, err := btcutil.DecodeAddress(p2sh, btc.MainNetParams())
	if err != nil {
		t.Fatalf("DecodeAddress returned error for p2sh: %v", err)
	}
	var scriptHash [20]byte
	copy(scriptHash[:], scriptAddr.ScriptAddress())
	if !store.CheckBTCScriptHash(scriptHash) {
		t.Fatalf("expected script hash target to match decoded p2sh address")
	}

	var rawHash [20]byte
	copy(rawHash[:], []byte{
		0x00, 0x11, 0x22, 0x33, 0x44,
		0x55, 0x66, 0x77, 0x88, 0x99,
		0xaa, 0xbb, 0xcc, 0xdd, 0xee,
		0xff, 0x00, 0x11, 0x22, 0x33,
	})
	if !store.CheckBTCPubKeyHash(rawHash) {
		t.Fatalf("expected generic hash160 target to match BTC pubkey-hash lookups")
	}
	if !store.CheckEVM(evm) {
		t.Fatalf("expected explicit 0x EVM target to match")
	}
	if store.CheckEVM("030821f53C79461511bCf64367eCc9D013060408") {
		t.Fatalf("did not expect raw hex to be accepted as an explicit EVM address")
	}
	if !store.CheckEVM("0x00112233445566778899aabbccddeeff00112233") {
		t.Fatalf("expected generic hash160 target to also match EVM 20-byte lookups")
	}
	if store.EVMTargetCount() != 1 {
		t.Fatalf("unexpected EVM target count: %d", store.EVMTargetCount())
	}
	if store.Hash160TargetCount() != 1 {
		t.Fatalf("unexpected hash160 target count: %d", store.Hash160TargetCount())
	}
}

func TestLoadAddressesFromFileSkipsInvalidLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")

	const p2pkh = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
	content := "not an address\n" + p2pkh + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}

	store := NewTargetStore()
	if err := store.LoadAddressesFromFile(path); err != nil {
		t.Fatalf("LoadAddressesFromFile returned error: %v", err)
	}
	if store.BTCTargetCount() != 1 {
		t.Fatalf("unexpected BTC target count: %d", store.BTCTargetCount())
	}
}

func TestAddEVMRequiresHexPrefix(t *testing.T) {
	store := NewTargetStore()

	store.AddEVM("030821f53C79461511bCf64367eCc9D013060408")
	if store.EVMTargetCount() != 0 {
		t.Fatalf("raw hex should not be loaded as an explicit EVM target")
	}

	store.AddEVM("0x030821f53C79461511bCf64367eCc9D013060408")
	if store.EVMTargetCount() != 1 {
		t.Fatalf("prefixed EVM address should be loaded")
	}
}

func TestLoadAddressesFromFileRejectsAllInvalidLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")

	if err := os.WriteFile(path, []byte("not an address\nstill not an address\n"), 0o644); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}

	store := NewTargetStore()
	if err := store.LoadAddressesFromFile(path); err == nil {
		t.Fatalf("expected LoadAddressesFromFile to reject a file with no valid targets")
	}
}
