package hexutil

import (
	"encoding/hex"
	"strings"
)

func ParseHex20(value string) ([20]byte, bool) {
	var out [20]byte
	normalized := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	decoded, err := hex.DecodeString(normalized)
	if err != nil || len(decoded) != len(out) {
		return out, false
	}
	copy(out[:], decoded)
	return out, true
}

func ParsePrefixedHex20(value string) ([20]byte, bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(strings.ToLower(value), "0x") {
		return [20]byte{}, false
	}
	return ParseHex20(value)
}
