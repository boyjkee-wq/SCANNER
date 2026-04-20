package worker

import (
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"

	"crypto-audit/internal/evm"
	secporbit "crypto-audit/internal/secp"
	"crypto-audit/pkg/targets"
)

func TestProcessJobWithEndomorphismMatchesOrbitMember(t *testing.T) {
	baseBytes, err := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000001234")
	if err != nil {
		t.Fatalf("decode base key: %v", err)
	}
	basePriv, _ := btcec.PrivKeyFromBytes(baseBytes)

	orbit, err := secporbit.SixWayOrbit(basePriv)
	if err != nil {
		t.Fatalf("SixWayOrbit returned error: %v", err)
	}

	targetAddr, err := evm.GenerateAddressFromPrivKey(orbit[4].PrivKey)
	if err != nil {
		t.Fatalf("GenerateAddressFromPrivKey returned error: %v", err)
	}

	store := targets.NewTargetStore()
	store.AddEVM(targetAddr)

	pool := NewWorkerPoolWithWorkers(store, 1)
	pool.EnableEndomorphism(true)

	results, scanned, matches := pool.processJob(ScanJob{
		PrivKey: basePriv,
		JobType: ModePrivKey,
		JobID:   7,
	})

	if scanned != 6 {
		t.Fatalf("unexpected scanned count: got %d want 6", scanned)
	}
	if matches != 1 {
		t.Fatalf("unexpected matches count: got %d want 1", matches)
	}
	if len(results) != 1 {
		t.Fatalf("unexpected results length: got %d want 1", len(results))
	}

	result := results[0]
	if !result.Matched {
		t.Fatalf("expected matched result")
	}
	if result.Variant != "neg-phi" {
		t.Fatalf("unexpected variant: got %q want %q", result.Variant, "neg-phi")
	}
	if result.PrivateKey != hex.EncodeToString(orbit[4].PrivKey.Serialize()) {
		t.Fatalf("unexpected private key in result")
	}
	if result.EVMAddress != targetAddr {
		t.Fatalf("unexpected EVM address: got %q want %q", result.EVMAddress, targetAddr)
	}
}

func TestProcessJobWithoutEndomorphismDoesNotEmitUnmatchedByDefault(t *testing.T) {
	baseBytes, err := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000001234")
	if err != nil {
		t.Fatalf("decode base key: %v", err)
	}
	basePriv, _ := btcec.PrivKeyFromBytes(baseBytes)

	orbit, err := secporbit.SixWayOrbit(basePriv)
	if err != nil {
		t.Fatalf("SixWayOrbit returned error: %v", err)
	}

	targetAddr, err := evm.GenerateAddressFromPrivKey(orbit[1].PrivKey)
	if err != nil {
		t.Fatalf("GenerateAddressFromPrivKey returned error: %v", err)
	}

	store := targets.NewTargetStore()
	store.AddEVM(targetAddr)

	pool := NewWorkerPoolWithWorkers(store, 1)

	results, scanned, matches := pool.processJob(ScanJob{
		PrivKey: basePriv,
		JobType: ModePrivKey,
		JobID:   8,
	})

	if scanned != 1 {
		t.Fatalf("unexpected scanned count: got %d want 1", scanned)
	}
	if matches != 0 {
		t.Fatalf("unexpected matches count: got %d want 0", matches)
	}
	if len(results) != 0 {
		t.Fatalf("unexpected results length: got %d want 0", len(results))
	}
}

func TestProcessJobEmitUnmatchedReturnsPreview(t *testing.T) {
	baseBytes, err := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000001234")
	if err != nil {
		t.Fatalf("decode base key: %v", err)
	}
	basePriv, _ := btcec.PrivKeyFromBytes(baseBytes)

	store := targets.NewTargetStore()
	pool := NewWorkerPoolWithWorkers(store, 1)

	results, scanned, matches := pool.processJob(ScanJob{
		PrivKey:       basePriv,
		EmitUnmatched: true,
		JobType:       ModePrivKey,
		JobID:         9,
	})

	if scanned != 1 {
		t.Fatalf("unexpected scanned count: got %d want 1", scanned)
	}
	if matches != 0 {
		t.Fatalf("unexpected matches count: got %d want 0", matches)
	}
	if len(results) != 1 {
		t.Fatalf("unexpected results length: got %d want 1", len(results))
	}
	if results[0].Matched {
		t.Fatalf("did not expect a match")
	}
	if results[0].PrivateKey == "" || results[0].EVMAddress == "" || results[0].BTCAddresses == nil {
		t.Fatalf("expected preview result to be populated")
	}
}

func TestProcessJobReportsMnemonicDerivationErrors(t *testing.T) {
	store := targets.NewTargetStore()
	pool := NewWorkerPoolWithWorkers(store, 1)

	results, scanned, matches := pool.processJob(ScanJob{
		Seed:    []byte("seed"),
		JobType: ModeMnemonic,
		JobID:   10,
	})

	if scanned != 0 {
		t.Fatalf("unexpected scanned count: got %d want 0", scanned)
	}
	if matches != 0 {
		t.Fatalf("unexpected matches count: got %d want 0", matches)
	}
	if len(results) != 1 {
		t.Fatalf("unexpected results length: got %d want 1", len(results))
	}
	if results[0].Error == "" {
		t.Fatalf("expected derivation error to be reported")
	}
}

func TestProcessJobReportsMissingPrivKey(t *testing.T) {
	store := targets.NewTargetStore()
	pool := NewWorkerPoolWithWorkers(store, 1)

	results, scanned, matches := pool.processJob(ScanJob{
		JobType: ModePrivKey,
		JobID:   11,
	})

	if scanned != 0 {
		t.Fatalf("unexpected scanned count: got %d want 0", scanned)
	}
	if matches != 0 {
		t.Fatalf("unexpected matches count: got %d want 0", matches)
	}
	if len(results) != 1 {
		t.Fatalf("unexpected results length: got %d want 1", len(results))
	}
	if results[0].Error == "" {
		t.Fatalf("expected missing private key error")
	}
}

func TestProcessJobReportsUnsupportedScanMode(t *testing.T) {
	store := targets.NewTargetStore()
	pool := NewWorkerPoolWithWorkers(store, 1)

	results, scanned, matches := pool.processJob(ScanJob{
		JobType: ScanMode(99),
		JobID:   12,
	})

	if scanned != 0 {
		t.Fatalf("unexpected scanned count: got %d want 0", scanned)
	}
	if matches != 0 {
		t.Fatalf("unexpected matches count: got %d want 0", matches)
	}
	if len(results) != 1 {
		t.Fatalf("unexpected results length: got %d want 1", len(results))
	}
	if results[0].Error == "" {
		t.Fatalf("expected unsupported scan mode error")
	}
}
