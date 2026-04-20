package targets

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/btcsuite/btcd/btcutil"

	"crypto-audit/internal/btc"
	"crypto-audit/internal/hexutil"
)

// TargetStore holds target addresses for matching
type TargetStore struct {
	btcPubKeyHashTargets map[[20]byte]struct{}
	btcScriptHashTargets map[[20]byte]struct{}
	hash160Targets       map[[20]byte]struct{}
	evmTargets           map[[20]byte]struct{}
	btcMu                sync.RWMutex
	evmMu                sync.RWMutex
}

// NewTargetStore creates a new target store
func NewTargetStore() *TargetStore {
	return &TargetStore{
		btcPubKeyHashTargets: make(map[[20]byte]struct{}),
		btcScriptHashTargets: make(map[[20]byte]struct{}),
		hash160Targets:       make(map[[20]byte]struct{}),
		evmTargets:           make(map[[20]byte]struct{}),
	}
}

// LoadBTCFromFile loads BTC targets from a file
func (ts *TargetStore) LoadBTCFromFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			if err := ts.AddBTC(line); err != nil {
				return err
			}
		}
	}

	return scanner.Err()
}

// LoadEVMFromFile loads EVM targets from a file
func (ts *TargetStore) LoadEVMFromFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			ts.AddEVM(line)
		}
	}

	return scanner.Err()
}

// LoadAddressesFromFile loads a mixed BTC/EVM address file.
func (ts *TargetStore) LoadAddressesFromFile(filename string) error {
	if strings.EqualFold(filepath.Ext(filename), ".bin") {
		return ts.LoadHash160Bin(filename)
	}

	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	loaded := 0
	skipped := 0
	lineNo := 0
	lineErrors := make([]string, 0, 5)
	addLineError := func(cause error) {
		skipped++
		if len(lineErrors) < cap(lineErrors) {
			lineErrors = append(lineErrors, fmt.Sprintf("line %d: %v", lineNo, cause))
		}
	}
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if looksLikeHash160HexLine(line) {
			if err := ts.AddHash160Hex(extractHash160Hex(line)); err != nil {
				addLineError(err)
				continue
			}
			loaded++
			continue
		}

		if looksLikeEVMAddress(line) {
			ts.AddEVM(line)
			loaded++
			continue
		}

		if err := ts.AddBTC(line); err != nil {
			addLineError(err)
			continue
		}
		loaded++
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	if loaded == 0 && skipped > 0 {
		return fmt.Errorf("no valid targets loaded from %q; skipped %d invalid lines: %s", filename, skipped, strings.Join(lineErrors, "; "))
	}
	if skipped > 0 {
		log.Printf("loaded %d targets from %q; skipped %d invalid lines: %s", loaded, filename, skipped, strings.Join(lineErrors, "; "))
	}
	return nil
}

// LoadHash160Bin loads raw 20-byte hash160/address records from a .bin file.
func (ts *TargetStore) LoadHash160Bin(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	reader := bufio.NewReader(file)
	record := make([]byte, 20)
	for {
		_, err := io.ReadFull(reader, record)
		if err == nil {
			var hash [20]byte
			copy(hash[:], record)
			ts.AddHash160Hash(hash)
			continue
		}
		if err == io.EOF {
			return nil
		}
		if err == io.ErrUnexpectedEOF {
			return fmt.Errorf("invalid .bin hash160 file %q: size must be a multiple of 20 bytes", filename)
		}
		return err
	}
}

// AddBTC adds a BTC target address
func (ts *TargetStore) AddBTC(address string) error {
	decoded, err := btcutil.DecodeAddress(strings.TrimSpace(address), btc.MainNetParams())
	if err != nil {
		return fmt.Errorf("decode BTC address %q: %w", address, err)
	}

	scriptAddr := decoded.ScriptAddress()
	if len(scriptAddr) != 20 {
		return fmt.Errorf("unsupported BTC address %q: expected 20-byte hash payload", address)
	}

	var hash [20]byte
	copy(hash[:], scriptAddr)

	ts.btcMu.Lock()
	defer ts.btcMu.Unlock()

	switch decoded.(type) {
	case *btcutil.AddressPubKeyHash, *btcutil.AddressWitnessPubKeyHash:
		ts.btcPubKeyHashTargets[hash] = struct{}{}
	case *btcutil.AddressScriptHash:
		ts.btcScriptHashTargets[hash] = struct{}{}
	default:
		ts.hash160Targets[hash] = struct{}{}
	}

	return nil
}

// AddHash160Hash adds a raw 20-byte target that can match BTC hash160 or EVM 20-byte addresses.
func (ts *TargetStore) AddHash160Hash(hash [20]byte) {
	ts.btcMu.Lock()
	defer ts.btcMu.Unlock()
	ts.hash160Targets[hash] = struct{}{}
}

// AddHash160Hex adds a 20-byte hex target.
func (ts *TargetStore) AddHash160Hex(value string) error {
	hash, ok := hexutil.ParseHex20(value)
	if !ok {
		return fmt.Errorf("invalid hash160 %q: expected 40 hex chars", value)
	}

	ts.AddHash160Hash(hash)
	return nil
}

// AddEVM adds an EVM target address
func (ts *TargetStore) AddEVM(address string) {
	hash, ok := hexutil.ParsePrefixedHex20(address)
	if !ok {
		return
	}

	ts.evmMu.Lock()
	defer ts.evmMu.Unlock()
	ts.evmTargets[hash] = struct{}{}
}

// CheckBTCPubKeyHash checks a pubkey-hash target (legacy/bech32 P2WPKH payload).
func (ts *TargetStore) CheckBTCPubKeyHash(hash [20]byte) bool {
	ts.btcMu.RLock()
	defer ts.btcMu.RUnlock()

	if _, ok := ts.btcPubKeyHashTargets[hash]; ok {
		return true
	}
	if _, ok := ts.hash160Targets[hash]; ok {
		return true
	}
	return false
}

// CheckBTCScriptHash checks a script-hash target (nested SegWit P2SH payload).
func (ts *TargetStore) CheckBTCScriptHash(hash [20]byte) bool {
	ts.btcMu.RLock()
	defer ts.btcMu.RUnlock()

	if _, ok := ts.btcScriptHashTargets[hash]; ok {
		return true
	}
	if _, ok := ts.hash160Targets[hash]; ok {
		return true
	}
	return false
}

// CheckEVM checks if an EVM address matches any target
func (ts *TargetStore) CheckEVM(address string) bool {
	hash, ok := hexutil.ParsePrefixedHex20(address)
	if !ok {
		return false
	}
	return ts.CheckEVMHash(hash)
}

// CheckEVMHash checks a raw 20-byte EVM address against EVM and generic hash160 targets.
func (ts *TargetStore) CheckEVMHash(hash [20]byte) bool {
	ts.evmMu.RLock()
	_, ok := ts.evmTargets[hash]
	ts.evmMu.RUnlock()
	if ok {
		return true
	}

	ts.btcMu.RLock()
	defer ts.btcMu.RUnlock()
	_, ok = ts.hash160Targets[hash]
	return ok
}

// BTCTargetCount returns the number of BTC targets
func (ts *TargetStore) BTCTargetCount() int {
	ts.btcMu.RLock()
	defer ts.btcMu.RUnlock()
	return len(ts.btcPubKeyHashTargets) + len(ts.btcScriptHashTargets)
}

// EVMTargetCount returns the number of EVM targets
func (ts *TargetStore) EVMTargetCount() int {
	ts.evmMu.RLock()
	defer ts.evmMu.RUnlock()
	return len(ts.evmTargets)
}

// Hash160TargetCount returns the number of generic 20-byte hash targets.
func (ts *TargetStore) Hash160TargetCount() int {
	ts.btcMu.RLock()
	defer ts.btcMu.RUnlock()
	return len(ts.hash160Targets)
}

func looksLikeEVMAddress(value string) bool {
	_, ok := hexutil.ParsePrefixedHex20(value)
	return ok
}

func looksLikeHash160HexLine(value string) bool {
	value = extractHash160Hex(strings.TrimSpace(value))
	if strings.HasPrefix(strings.ToLower(value), "0x") {
		return false
	}
	_, ok := hexutil.ParseHex20(value)
	return ok
}

func extractHash160Hex(value string) string {
	value = strings.TrimSpace(value)
	for _, prefix := range []string{"ripemd160:", "ripemd:", "hash160:"} {
		if strings.HasPrefix(strings.ToLower(value), prefix) {
			return strings.TrimSpace(value[len(prefix):])
		}
	}
	return value
}
