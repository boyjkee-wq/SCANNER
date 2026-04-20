package secp

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestSixWayOrbitMatchesExpectedPrivateKeys(t *testing.T) {
	baseBytes, err := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000001234")
	if err != nil {
		t.Fatalf("decode base key: %v", err)
	}
	basePriv, _ := btcec.PrivKeyFromBytes(baseBytes)

	orbit, err := SixWayOrbit(basePriv)
	if err != nil {
		t.Fatalf("SixWayOrbit returned error: %v", err)
	}
	if len(orbit) != 6 {
		t.Fatalf("unexpected orbit size: got %d want 6", len(orbit))
	}

	baseScalar, err := scalarFromPrivKey(basePriv)
	if err != nil {
		t.Fatalf("scalarFromPrivKey returned error: %v", err)
	}
	phiScalar := new(secp256k1.ModNScalar).Mul2(baseScalar, endoLambda)
	phi2Scalar := new(secp256k1.ModNScalar).Mul2(phiScalar, endoLambda)

	tests := []struct {
		label  string
		member OrbitMember
		scalar *secp256k1.ModNScalar
	}{
		{label: "base", member: orbit[0], scalar: baseScalar},
		{label: "phi", member: orbit[1], scalar: phiScalar},
		{label: "phi2", member: orbit[2], scalar: phi2Scalar},
		{label: "neg-base", member: orbit[3], scalar: new(secp256k1.ModNScalar).NegateVal(baseScalar)},
		{label: "neg-phi", member: orbit[4], scalar: new(secp256k1.ModNScalar).NegateVal(phiScalar)},
		{label: "neg-phi2", member: orbit[5], scalar: new(secp256k1.ModNScalar).NegateVal(phi2Scalar)},
	}

	seen := make(map[string]struct{}, len(tests))
	for _, test := range tests {
		if test.member.Label != test.label {
			t.Fatalf("unexpected label: got %q want %q", test.member.Label, test.label)
		}

		expectedPriv := btcec.PrivKeyFromScalar(test.scalar)
		if !bytes.Equal(test.member.PrivKey.Serialize(), expectedPriv.Serialize()) {
			t.Fatalf("unexpected private key for %s", test.label)
		}
		if !test.member.PubKey.IsEqual(expectedPriv.PubKey()) {
			t.Fatalf("unexpected public key for %s", test.label)
		}

		compressed := hex.EncodeToString(test.member.PubKey.SerializeCompressed())
		if _, ok := seen[compressed]; ok {
			t.Fatalf("duplicate public key for %s", test.label)
		}
		seen[compressed] = struct{}{}
	}
}
