package btc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"golang.org/x/crypto/ripemd160"
)

// AddressType defines the type of Bitcoin address
type AddressType int

const (
	AddressTypeLegacy       AddressType = iota // P2PKH
	AddressTypeSegWit                          // P2SH (nested SegWit)
	AddressTypeNativeSegWit                    // Bech32
)

// AddressResult contains a generated Bitcoin address and its components
type AddressResult struct {
	Address     string
	AddressType AddressType
	PublicKey   *btcec.PublicKey
	PrivateKey  *btcec.PrivateKey
}

// GenerateLegacyAddress generates a P2PKH (Legacy) address
func GenerateLegacyAddress(pubKey *btcec.PublicKey, network *chaincfg.Params) (string, error) {
	pubKeyBytes := pubKey.SerializeCompressed()

	// HASH160 = RIPEMD160(SHA256(pubkey))
	hash160 := hash160(pubKeyBytes)

	// Encode with version byte
	addr, err := btcutil.NewAddressPubKeyHash(hash160, network)
	if err != nil {
		return "", err
	}

	return addr.EncodeAddress(), nil
}

// GenerateSegWitAddress generates a P2SH (nested SegWit) address
func GenerateSegWitAddress(pubKey *btcec.PublicKey, network *chaincfg.Params) (string, error) {
	pubKeyBytes := pubKey.SerializeCompressed()

	// HASH160 for witness program
	pubKeyHash := hash160(pubKeyBytes)

	// Create P2WPKH address first
	witnessProg := witnessProgram(pubKeyHash)
	redeemScriptHash := hash160(witnessProg)

	// Then wrap in P2SH
	addr, err := btcutil.NewAddressScriptHashFromHash(redeemScriptHash, network)
	if err != nil {
		return "", err
	}

	return addr.EncodeAddress(), nil
}

// GenerateNativeSegWitAddress generates a Bech32 (Native SegWit) address
func GenerateNativeSegWitAddress(pubKey *btcec.PublicKey, network *chaincfg.Params) (string, error) {
	pubKeyBytes := pubKey.SerializeCompressed()
	hash160 := hash160(pubKeyBytes)

	addr, err := btcutil.NewAddressWitnessPubKeyHash(hash160, network)
	if err != nil {
		return "", err
	}

	return addr.EncodeAddress(), nil
}

// hash160 computes RIPEMD160(SHA256(data))
func hash160(data []byte) []byte {
	sha := sha256.Sum256(data)
	// Using simple RIPEMD160 implementation
	return ripemd160Hash(sha[:])
}

// ripemd160Hash computes RIPEMD160 hash
func ripemd160Hash(data []byte) []byte {
	h := ripemd160.New()
	h.Write(data)
	return h.Sum(nil)
}

// witnessProgram creates a version 0 witness program
func witnessProgram(hash []byte) []byte {
	result := make([]byte, 22)
	result[0] = 0x00 // Version 0
	result[1] = 20   // Length
	copy(result[2:], hash)
	return result
}

// BTCAddressSet contains all three Bitcoin address formats
type BTCAddressSet struct {
	Legacy       string // P2PKH
	SegWit       string // P2SH (nested SegWit)
	NativeSegWit string // Bech32
	PubKeyHash   [20]byte
	ScriptHash   [20]byte
	PublicKey    *btcec.PublicKey
	PrivateKey   *btcec.PrivateKey
}

// GenerateAddressHashes computes the reusable BTC hash payloads from a public key.
func GenerateAddressHashes(pubKey *btcec.PublicKey) (*BTCAddressSet, error) {
	if pubKey == nil {
		return nil, fmt.Errorf("nil public key")
	}

	pubKeyBytes := pubKey.SerializeCompressed()
	pubKeyHash := hash160(pubKeyBytes)
	witnessProg := witnessProgram(pubKeyHash)
	redeemScriptHash := hash160(witnessProg)

	var pubKeyHashArray [20]byte
	copy(pubKeyHashArray[:], pubKeyHash)
	var scriptHashArray [20]byte
	copy(scriptHashArray[:], redeemScriptHash)

	return &BTCAddressSet{
		PubKeyHash: pubKeyHashArray,
		ScriptHash: scriptHashArray,
		PublicKey:  pubKey,
	}, nil
}

// PopulateEncodedAddresses fills the string address forms from precomputed hashes.
func PopulateEncodedAddresses(addrs *BTCAddressSet, network *chaincfg.Params) error {
	if addrs == nil {
		return fmt.Errorf("nil BTC address set")
	}

	legacyAddrObj, err := btcutil.NewAddressPubKeyHash(addrs.PubKeyHash[:], network)
	if err != nil {
		return err
	}
	segWitAddrObj, err := btcutil.NewAddressScriptHashFromHash(addrs.ScriptHash[:], network)
	if err != nil {
		return err
	}
	nativeSegWitAddrObj, err := btcutil.NewAddressWitnessPubKeyHash(addrs.PubKeyHash[:], network)
	if err != nil {
		return err
	}

	addrs.Legacy = legacyAddrObj.EncodeAddress()
	addrs.SegWit = segWitAddrObj.EncodeAddress()
	addrs.NativeSegWit = nativeSegWitAddrObj.EncodeAddress()
	return nil
}

// GenerateAllAddresses generates all three address types from a public key.
func GenerateAllAddresses(pubKey *btcec.PublicKey, network *chaincfg.Params) (*BTCAddressSet, error) {
	addrs, err := GenerateAddressHashes(pubKey)
	if err != nil {
		return nil, err
	}
	if err := PopulateEncodedAddresses(addrs, network); err != nil {
		return nil, err
	}
	return addrs, nil
}

// FormatAddress formats an address for display
func FormatAddress(addr string, addrType AddressType) string {
	typeStr := "Unknown"
	switch addrType {
	case AddressTypeLegacy:
		typeStr = "Legacy (P2PKH)"
	case AddressTypeSegWit:
		typeStr = "SegWit (P2SH)"
	case AddressTypeNativeSegWit:
		typeStr = "Native SegWit (Bech32)"
	}
	return fmt.Sprintf("[%s] %s", typeStr, addr)
}

// PublicKeyToHex converts a public key to hex string
func PublicKeyToHex(pubKey *btcec.PublicKey) string {
	if pubKey == nil {
		return ""
	}

	return hex.EncodeToString(pubKey.SerializeCompressed())
}

// MainNetParams returns Bitcoin mainnet parameters
func MainNetParams() *chaincfg.Params {
	return &chaincfg.MainNetParams
}

// TestNetParams returns Bitcoin testnet parameters
func TestNetParams() *chaincfg.Params {
	return &chaincfg.TestNet3Params
}

// RegTestParams returns Bitcoin regtest parameters
func RegTestParams() *chaincfg.Params {
	return &chaincfg.RegressionNetParams
}
