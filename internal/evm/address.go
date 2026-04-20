package evm

import (
	"encoding/hex"
	"fmt"
	"strings"

	"crypto-audit/internal/hexutil"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/sha3"
)

// AddressResult contains a generated EVM address and its components
type AddressResult struct {
	Address     string
	AddressHash [20]byte
	PublicKey   *secp256k1.PublicKey
	PrivateKey  *secp256k1.PrivateKey
}

// GenerateAddressHash computes the raw 20-byte EVM address from a public key.
func GenerateAddressHash(pubKey *secp256k1.PublicKey) ([20]byte, error) {
	var addressHash [20]byte
	if pubKey == nil {
		return addressHash, fmt.Errorf("nil public key")
	}

	pubKeyBytes := pubKey.SerializeUncompressed()[1:] // Remove 0x04 prefix

	hash := sha3.NewLegacyKeccak256()
	if _, err := hash.Write(pubKeyBytes); err != nil {
		return addressHash, err
	}
	sum := hash.Sum(nil)
	copy(addressHash[:], sum[len(sum)-20:])
	return addressHash, nil
}

// FormatAddressHash formats a raw 20-byte address as EIP-55.
func FormatAddressHash(addressHash [20]byte) string {
	address := "0x" + hex.EncodeToString(addressHash[:])
	return FormatAddress(address)
}

// GenerateAddress generates an Ethereum-compatible address from a public key.
func GenerateAddress(pubKey *secp256k1.PublicKey) (string, error) {
	addressHash, err := GenerateAddressHash(pubKey)
	if err != nil {
		return "", err
	}
	return FormatAddressHash(addressHash), nil
}

// GenerateAddressFromPrivKey generates an EVM address directly from a private key
func GenerateAddressFromPrivKey(privKey *secp256k1.PrivateKey) (string, error) {
	if privKey == nil {
		return "", fmt.Errorf("nil private key")
	}

	pubKey := privKey.PubKey()
	return GenerateAddress(pubKey)
}

// FormatAddress formats an address with checksum (EIP-55)
func FormatAddress(address string) string {
	// Remove 0x prefix if present
	addr := strings.TrimPrefix(address, "0x")
	if len(addr) != 40 {
		return address
	}

	hash := sha3.NewLegacyKeccak256()
	if _, err := hash.Write([]byte(strings.ToLower(addr))); err != nil {
		return address
	}
	hashHex := hex.EncodeToString(hash.Sum(nil))

	result := make([]byte, 40)
	for i := 0; i < 40; i++ {
		nibble, ok := hexNibble(hashHex[i])
		if !ok {
			return address
		}
		if nibble >= 8 {
			result[i] = strings.ToUpper(string(addr[i]))[0]
		} else {
			result[i] = strings.ToLower(string(addr[i]))[0]
		}
	}

	return "0x" + string(result)
}

// PublicKeyToHex converts a public key to hex string (uncompressed format)
func PublicKeyToHex(pubKey *secp256k1.PublicKey) string {
	if pubKey == nil {
		return ""
	}

	return hex.EncodeToString(pubKey.SerializeUncompressed())
}

// PrivateKeyToHex converts a private key to hex string
func PrivateKeyToHex(privKey *secp256k1.PrivateKey) string {
	if privKey == nil {
		return ""
	}

	return hex.EncodeToString(privKey.Serialize())
}

// ParseAddress parses a hex address string
func ParseAddress(address string) ([]byte, error) {
	hash, ok := hexutil.ParseHex20(address)
	if !ok {
		addr := strings.TrimPrefix(strings.TrimSpace(address), "0x")
		return nil, fmt.Errorf("invalid address: expected 40 hex chars, got %d", len(addr))
	}
	return hash[:], nil
}

// GenerateAllEVMData generates address and key hex strings
func GenerateAllEVMData(privKey *secp256k1.PrivateKey) (*AddressResult, error) {
	if privKey == nil {
		return nil, fmt.Errorf("nil private key")
	}

	pubKey := privKey.PubKey()
	addressHash, err := GenerateAddressHash(pubKey)
	if err != nil {
		return nil, err
	}

	return &AddressResult{
		Address:     FormatAddressHash(addressHash),
		AddressHash: addressHash,
		PublicKey:   pubKey,
		PrivateKey:  privKey,
	}, nil
}

func hexNibble(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}
