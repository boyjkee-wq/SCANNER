package derivation

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/ripemd160"
)

var (
	ErrInvalidPath          = errors.New("invalid derivation path")
	ErrInvalidIndex         = errors.New("invalid derivation index")
	ErrHardenedNotSupported = errors.New("hardened derivation not supported at this level")
)

const (
	FirstHardenedIndex = uint32(0x80000000)
	MaxDerivationIndex = uint32(0x80000000 - 1)
)

// CoinType defines the cryptocurrency type
type CoinType uint32

const (
	CoinTypeBTC  CoinType = 0
	CoinTypeETH  CoinType = 60
	CoinTypeLTC  CoinType = 2
	CoinTypeDOGE CoinType = 3
)

// Purpose defines the derivation purpose
type Purpose uint32

const (
	PurposeBIP44 Purpose = 44 // Legacy P2PKH
	PurposeBIP49 Purpose = 49 // Nested SegWit P2SH
	PurposeBIP84 Purpose = 84 // Native SegWit Bech32
)

// DerivationPath represents a BIP-32 derivation path
type DerivationPath struct {
	Purpose    Purpose
	CoinType   CoinType
	Account    uint32
	Change     uint32 // 0 = external, 1 = internal
	AddressIdx uint32
}

// ParsePath parses a derivation path string like "m/44'/0'/0'/0/0"
func ParsePath(path string) (*DerivationPath, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, ErrInvalidPath
	}

	parts := strings.Split(path, "/")
	if len(parts) < 5 {
		return nil, ErrInvalidPath
	}

	// Remove 'm' prefix if present
	if parts[0] == "m" {
		parts = parts[1:]
	}

	if len(parts) != 5 {
		return nil, fmt.Errorf("%w: expected 5 components, got %d", ErrInvalidPath, len(parts))
	}

	purpose, err := parseComponent(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid purpose: %w", err)
	}

	coinType, err := parseComponent(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid coin type: %w", err)
	}

	account, err := parseComponent(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid account: %w", err)
	}

	change, err := parseComponent(parts[3])
	if err != nil {
		return nil, fmt.Errorf("invalid change: %w", err)
	}

	addressIdx, err := parseComponent(parts[4])
	if err != nil {
		return nil, fmt.Errorf("invalid address index: %w", err)
	}

	return &DerivationPath{
		Purpose:    Purpose(purpose),
		CoinType:   CoinType(coinType),
		Account:    account,
		Change:     change,
		AddressIdx: addressIdx,
	}, nil
}

// parseComponent parses a path component like "44'" or "0"
func parseComponent(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, ErrInvalidIndex
	}

	hardened := strings.HasSuffix(s, "'") || strings.HasSuffix(s, "h")
	if hardened {
		s = s[:len(s)-1]
	}

	idx, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, ErrInvalidIndex
	}

	if uint32(idx) > MaxDerivationIndex {
		return 0, ErrInvalidIndex
	}

	if hardened {
		return uint32(idx) + FirstHardenedIndex, nil
	}

	return uint32(idx), nil
}

// String returns the string representation of the path
func (p *DerivationPath) String() string {
	return fmt.Sprintf(
		"m/%s/%s/%s/%d/%d",
		formatPathComponent(uint32(p.Purpose)),
		formatPathComponent(uint32(p.CoinType)),
		formatPathComponent(p.Account),
		p.Change,
		p.AddressIdx,
	)
}

func formatPathComponent(index uint32) string {
	if index >= FirstHardenedIndex {
		return fmt.Sprintf("%d'", index-FirstHardenedIndex)
	}
	return fmt.Sprintf("%d", index)
}

// PathRange represents a range of derivation paths
type PathRange struct {
	BasePath *DerivationPath
	Start    uint32
	End      uint32
}

// ParsePathRange parses a path range like "m/44'/0'/0'/0/0-10"
func ParsePathRange(pathRange string) (*PathRange, error) {
	// Match pattern like "m/44'/0'/0'/0/0-10"
	re := regexp.MustCompile(`^(.+?)-(\d+)$`)
	matches := re.FindStringSubmatch(pathRange)
	if len(matches) != 3 {
		// Try single path
		path, err := ParsePath(pathRange)
		if err != nil {
			return nil, err
		}
		return &PathRange{
			BasePath: path,
			Start:    path.AddressIdx,
			End:      path.AddressIdx,
		}, nil
	}

	basePath, err := ParsePath(matches[1])
	if err != nil {
		return nil, err
	}

	endIdx, err := strconv.ParseUint(matches[2], 10, 32)
	if err != nil {
		return nil, ErrInvalidIndex
	}
	if uint32(endIdx) > MaxDerivationIndex || uint32(endIdx) < basePath.AddressIdx {
		return nil, ErrInvalidIndex
	}

	return &PathRange{
		BasePath: basePath,
		Start:    basePath.AddressIdx,
		End:      uint32(endIdx),
	}, nil
}

// GeneratePaths generates all paths in the range
func (pr *PathRange) GeneratePaths() []*DerivationPath {
	if pr == nil || pr.BasePath == nil || pr.Start > pr.End {
		return nil
	}

	var paths []*DerivationPath
	for i := pr.Start; ; i++ {
		paths = append(paths, &DerivationPath{
			Purpose:    pr.BasePath.Purpose,
			CoinType:   pr.BasePath.CoinType,
			Account:    pr.BasePath.Account,
			Change:     pr.BasePath.Change,
			AddressIdx: i,
		})
		if i == pr.End {
			break
		}
	}
	return paths
}

// HDKey represents a hierarchical deterministic key
type HDKey struct {
	Key         *secp256k1.PrivateKey
	ChainCode   []byte
	Depth       uint8
	ChildIndex  uint32
	Fingerprint []byte
}

// DeriveChild derives a child key using BIP-32
func (k *HDKey) DeriveChild(index uint32, hardened bool) (*HDKey, error) {
	if hardened && index < FirstHardenedIndex {
		index += FirstHardenedIndex
	}

	// Create data for HMAC
	var data []byte
	if hardened {
		data = append([]byte{0x00}, k.Key.Serialize()...)
	} else {
		pubKey := k.Key.PubKey()
		data = pubKey.SerializeCompressed()
	}

	indexBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(indexBytes, index)
	data = append(data, indexBytes...)

	// HMAC-SHA512
	h := hmac.New(sha512.New, k.ChainCode)
	h.Write(data)
	hash := h.Sum(nil)

	left := hash[:32]
	right := hash[32:]

	// Parse left as scalar and add to parent key
	leftInt := new(big.Int).SetBytes(left)
	if leftInt.Sign() == 0 || leftInt.Cmp(secp256k1.S256().N) >= 0 {
		return nil, errors.New("invalid child key")
	}
	parentKeyInt := new(big.Int).SetBytes(k.Key.Serialize())

	childKeyInt := new(big.Int).Add(leftInt, parentKeyInt)
	childKeyInt.Mod(childKeyInt, secp256k1.S256().N)

	if childKeyInt.Cmp(big.NewInt(0)) == 0 {
		return nil, errors.New("invalid child key")
	}

	// Convert back to private key
	childKeyBytes := childKeyInt.Bytes()
	if len(childKeyBytes) > 32 {
		return nil, errors.New("child key too long")
	}

	// Pad to 32 bytes
	paddedKey := make([]byte, 32)
	copy(paddedKey[32-len(childKeyBytes):], childKeyBytes)

	childPrivKey := secp256k1.PrivKeyFromBytes(paddedKey)
	parentFingerprint := hash160(k.Key.PubKey().SerializeCompressed())[:4]

	return &HDKey{
		Key:         childPrivKey,
		ChainCode:   right,
		Depth:       k.Depth + 1,
		ChildIndex:  index,
		Fingerprint: append([]byte(nil), parentFingerprint...),
	}, nil
}

// DeriveFromSeed creates the master HD key from a seed
func DeriveFromSeed(seed []byte) (*HDKey, error) {
	h := hmac.New(sha512.New, []byte("Bitcoin seed"))
	h.Write(seed)
	hash := h.Sum(nil)
	leftInt := new(big.Int).SetBytes(hash[:32])
	if leftInt.Sign() == 0 || leftInt.Cmp(secp256k1.S256().N) >= 0 {
		return nil, errors.New("invalid master key")
	}

	masterKey := secp256k1.PrivKeyFromBytes(hash[:32])

	return &HDKey{
		Key:         masterKey,
		ChainCode:   hash[32:],
		Depth:       0,
		ChildIndex:  0,
		Fingerprint: []byte{0x00, 0x00, 0x00, 0x00},
	}, nil
}

func hash160(data []byte) []byte {
	sha := sha256.Sum256(data)
	h := ripemd160.New()
	h.Write(sha[:])
	return h.Sum(nil)
}

// DeriveKeyAtPath derives a key at the specified path
func DeriveKeyAtPath(masterKey *HDKey, path *DerivationPath) (*HDKey, error) {
	current := masterKey

	// Derive purpose
	purposeKey, err := current.DeriveChild(uint32(path.Purpose), true)
	if err != nil {
		return nil, err
	}
	current = purposeKey

	// Derive coin type
	coinKey, err := current.DeriveChild(uint32(path.CoinType), true)
	if err != nil {
		return nil, err
	}
	current = coinKey

	// Derive account
	accountKey, err := current.DeriveChild(path.Account, true)
	if err != nil {
		return nil, err
	}
	current = accountKey

	// Derive change (not hardened)
	changeKey, err := current.DeriveChild(path.Change, false)
	if err != nil {
		return nil, err
	}
	current = changeKey

	// Derive address index (not hardened)
	addressKey, err := current.DeriveChild(path.AddressIdx, false)
	if err != nil {
		return nil, err
	}

	return addressKey, nil
}

// BatchDeriveKeys derives multiple keys concurrently
func BatchDeriveKeys(masterKey *HDKey, paths []*DerivationPath) ([]*HDKey, error) {
	keys := make([]*HDKey, len(paths))
	for i, path := range paths {
		key, err := DeriveKeyAtPath(masterKey, path)
		if err != nil {
			return nil, err
		}
		keys[i] = key
	}
	return keys, nil
}
