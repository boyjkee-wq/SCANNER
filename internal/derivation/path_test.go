package derivation

import "testing"

func TestParsePathRangeSinglePathPreservesAddressIndex(t *testing.T) {
	pathRange, err := ParsePathRange("m/44'/0'/0'/0/5")
	if err != nil {
		t.Fatalf("ParsePathRange returned error: %v", err)
	}

	paths := pathRange.GeneratePaths()
	if len(paths) != 1 {
		t.Fatalf("unexpected path count: got %d want 1", len(paths))
	}
	if paths[0].AddressIdx != 5 {
		t.Fatalf("unexpected address index: got %d want 5", paths[0].AddressIdx)
	}
}

func TestParsePathRangeRejectsEndBeforeStart(t *testing.T) {
	if _, err := ParsePathRange("m/44'/0'/0'/0/10-5"); err == nil {
		t.Fatalf("expected ParsePathRange to reject range end before start")
	}
}

func TestParsePathRangeRejectsHardenedRangeEnd(t *testing.T) {
	if _, err := ParsePathRange("m/44'/0'/0'/0/0-4294967295"); err == nil {
		t.Fatalf("expected ParsePathRange to reject hardened-size range end")
	}
}

func TestGeneratePathsDoesNotOverflowAtMaxUint32(t *testing.T) {
	pathRange := &PathRange{
		BasePath: &DerivationPath{},
		Start:    ^uint32(0),
		End:      ^uint32(0),
	}

	paths := pathRange.GeneratePaths()
	if len(paths) != 1 {
		t.Fatalf("unexpected path count: got %d want 1", len(paths))
	}
	if paths[0].AddressIdx != ^uint32(0) {
		t.Fatalf("unexpected address index: got %d", paths[0].AddressIdx)
	}
}

func TestDeriveChildUpdatesParentFingerprint(t *testing.T) {
	masterKey, err := DeriveFromSeed([]byte("seed"))
	if err != nil {
		t.Fatalf("DeriveFromSeed returned error: %v", err)
	}

	childKey, err := masterKey.DeriveChild(0, false)
	if err != nil {
		t.Fatalf("DeriveChild returned error: %v", err)
	}

	want := hash160(masterKey.Key.PubKey().SerializeCompressed())[:4]
	if string(childKey.Fingerprint) != string(want) {
		t.Fatalf("unexpected child fingerprint: got %x want %x", childKey.Fingerprint, want)
	}
}
