package secp

import (
	"encoding/hex"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type OrbitMember struct {
	Label   string
	PrivKey *btcec.PrivateKey
	PubKey  *btcec.PublicKey
}

var (
	endoLambda = mustModNScalarHex("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72")
	endoBeta   = mustFieldValHex("7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee")
)

// SixWayOrbit expands a secp256k1 private key into the base point, phi(P),
// phi^2(P), and their negations while preserving the corresponding private keys.
func SixWayOrbit(basePriv *btcec.PrivateKey) ([]OrbitMember, error) {
	return SixWayOrbitWithPublicKey(basePriv, nil)
}

// SixWayOrbitWithPublicKey expands a secp256k1 private key into its 6-way orbit
// and reuses the provided base public key when available.
func SixWayOrbitWithPublicKey(basePriv *btcec.PrivateKey, basePub *btcec.PublicKey) ([]OrbitMember, error) {
	if basePriv == nil {
		return nil, fmt.Errorf("nil private key")
	}

	baseScalar, err := scalarFromPrivKey(basePriv)
	if err != nil {
		return nil, err
	}

	if basePub == nil {
		basePub = basePriv.PubKey()
	}
	phiPub, err := phiPublicKey(basePub)
	if err != nil {
		return nil, err
	}
	phi2Pub, err := phiPublicKey(phiPub)
	if err != nil {
		return nil, err
	}

	phiScalar := new(secp256k1.ModNScalar).Mul2(baseScalar, endoLambda)
	phi2Scalar := new(secp256k1.ModNScalar).Mul2(phiScalar, endoLambda)
	negBaseScalar := new(secp256k1.ModNScalar).NegateVal(baseScalar)
	negPhiScalar := new(secp256k1.ModNScalar).NegateVal(phiScalar)
	negPhi2Scalar := new(secp256k1.ModNScalar).NegateVal(phi2Scalar)

	return []OrbitMember{
		{Label: "base", PrivKey: btcec.PrivKeyFromScalar(baseScalar), PubKey: basePub},
		{Label: "phi", PrivKey: btcec.PrivKeyFromScalar(phiScalar), PubKey: phiPub},
		{Label: "phi2", PrivKey: btcec.PrivKeyFromScalar(phi2Scalar), PubKey: phi2Pub},
		{Label: "neg-base", PrivKey: btcec.PrivKeyFromScalar(negBaseScalar), PubKey: negatePublicKey(basePub)},
		{Label: "neg-phi", PrivKey: btcec.PrivKeyFromScalar(negPhiScalar), PubKey: negatePublicKey(phiPub)},
		{Label: "neg-phi2", PrivKey: btcec.PrivKeyFromScalar(negPhi2Scalar), PubKey: negatePublicKey(phi2Pub)},
	}, nil
}

func scalarFromPrivKey(privKey *btcec.PrivateKey) (*secp256k1.ModNScalar, error) {
	var scalar secp256k1.ModNScalar
	if overflow := scalar.SetByteSlice(privKey.Serialize()); overflow {
		return nil, fmt.Errorf("private key overflowed scalar order")
	}
	if scalar.IsZero() {
		return nil, fmt.Errorf("private key scalar is zero")
	}
	return &scalar, nil
}

func phiPublicKey(pubKey *btcec.PublicKey) (*btcec.PublicKey, error) {
	if pubKey == nil {
		return nil, fmt.Errorf("nil public key")
	}

	var point secp256k1.JacobianPoint
	pubKey.AsJacobian(&point)
	point.ToAffine()
	point.X.Mul(endoBeta).Normalize()
	point.Y.Normalize()

	return btcec.NewPublicKey(&point.X, &point.Y), nil
}

func negatePublicKey(pubKey *btcec.PublicKey) *btcec.PublicKey {
	var point secp256k1.JacobianPoint
	pubKey.AsJacobian(&point)
	point.ToAffine()
	point.X.Normalize()
	point.Y.Negate(1).Normalize()

	return btcec.NewPublicKey(&point.X, &point.Y)
}

func mustModNScalarHex(value string) *secp256k1.ModNScalar {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(fmt.Sprintf("decode mod n scalar %q: %v", value, err))
	}

	var scalar secp256k1.ModNScalar
	if overflow := scalar.SetByteSlice(decoded); overflow {
		panic(fmt.Sprintf("scalar %q overflows secp256k1 order", value))
	}
	return &scalar
}

func mustFieldValHex(value string) *secp256k1.FieldVal {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(fmt.Sprintf("decode field value %q: %v", value, err))
	}

	var field secp256k1.FieldVal
	if overflow := field.SetByteSlice(decoded); overflow {
		panic(fmt.Sprintf("field value %q overflows secp256k1 field", value))
	}
	field.Normalize()
	return &field
}
