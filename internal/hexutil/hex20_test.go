package hexutil

import "testing"

func TestParseHex20AcceptsRawAndPrefixed(t *testing.T) {
	const raw = "00112233445566778899aabbccddeeff00112233"

	if _, ok := ParseHex20(raw); !ok {
		t.Fatalf("expected raw hex20 to parse")
	}
	if _, ok := ParseHex20("0x" + raw); !ok {
		t.Fatalf("expected prefixed hex20 to parse")
	}
}

func TestParsePrefixedHex20RequiresPrefix(t *testing.T) {
	const raw = "00112233445566778899aabbccddeeff00112233"

	if _, ok := ParsePrefixedHex20(raw); ok {
		t.Fatalf("did not expect raw hex20 to parse as prefixed")
	}
	if _, ok := ParsePrefixedHex20("0x" + raw); !ok {
		t.Fatalf("expected prefixed hex20 to parse")
	}
}

func TestParseHex20RejectsInvalidLengthAndChars(t *testing.T) {
	if _, ok := ParseHex20("001122"); ok {
		t.Fatalf("did not expect short hex to parse")
	}
	if _, ok := ParseHex20("zz112233445566778899aabbccddeeff00112233"); ok {
		t.Fatalf("did not expect invalid hex chars to parse")
	}
}
