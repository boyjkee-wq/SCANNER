package secp

import (
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// SequentialPublicKeyGenerator produces consecutive public keys for
// k*G, (k+1)*G, (k+2)*G... using Jacobian point addition instead of
// repeating a full scalar multiplication per key.
type SequentialPublicKeyGenerator struct {
	current secp256k1.JacobianPoint
	step    secp256k1.JacobianPoint
}

func NewSequentialPublicKeyGenerator(startKey []byte) (*SequentialPublicKeyGenerator, error) {
	var scalar secp256k1.ModNScalar
	if overflow := scalar.SetByteSlice(startKey); overflow {
		return nil, fmt.Errorf("start key overflows secp256k1 order")
	}
	if scalar.IsZero() {
		return nil, fmt.Errorf("start key cannot be zero")
	}

	var current secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&scalar, &current)

	var one secp256k1.ModNScalar
	one.SetInt(1)

	var step secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&one, &step)
	step.ToAffine()

	return &SequentialPublicKeyGenerator{
		current: current,
		step:    step,
	}, nil
}

func (g *SequentialPublicKeyGenerator) NextPublicKey() *btcec.PublicKey {
	point := g.current
	point.ToAffine()

	pubKey := btcec.NewPublicKey(&point.X, &point.Y)
	secp256k1.AddNonConst(&g.current, &g.step, &g.current)

	return pubKey
}
