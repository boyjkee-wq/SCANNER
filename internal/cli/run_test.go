package cli

import (
	"math/big"
	"testing"
)

func TestParseFlagsOutputAndRandomStart(t *testing.T) {
	cfg, err := parseFlags([]string{"-mode", "privkey", "-bits", "71", "-R", "-e", "-o", "hits.txt"})
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}

	if !cfg.randomStart {
		t.Fatalf("expected randomStart to be enabled")
	}
	if cfg.outputFile != "hits.txt" {
		t.Fatalf("unexpected outputFile: %q", cfg.outputFile)
	}
	if cfg.bits != 71 {
		t.Fatalf("unexpected exact bits: %d", cfg.bits)
	}
	if !cfg.endomorphism {
		t.Fatalf("expected endomorphism to be enabled")
	}
}

func TestParseFlagsDefaultOutputFile(t *testing.T) {
	cfg, err := parseFlags([]string{"-mode", "privkey", "-bits", "71"})
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}

	if cfg.outputFile != "Found.txt" {
		t.Fatalf("unexpected default output file: %q", cfg.outputFile)
	}
}

func TestParseFlagsConvertModeAcceptsMultipleInputs(t *testing.T) {
	cfg, err := parseFlags([]string{"-mode", "convert", "-i", ".\\btc.txt, .\\evm.txt;.\\hashes.txt", "-o", ".\\targets.bin"})
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}

	if len(cfg.inputFiles) != 3 {
		t.Fatalf("unexpected input file count: %d", len(cfg.inputFiles))
	}
	if cfg.outputFile != ".\\targets.bin" {
		t.Fatalf("unexpected outputFile: %q", cfg.outputFile)
	}
}

func TestParseFlagsConvertModeRequiresBinOutput(t *testing.T) {
	if _, err := parseFlags([]string{"-mode", "convert", "-i", ".\\btc.txt", "-o", ".\\targets.txt"}); err == nil {
		t.Fatalf("expected parseFlags to reject non-bin output")
	}
}

func TestParseFlagsRejectsNonPositiveStatsInterval(t *testing.T) {
	if _, err := parseFlags([]string{"-mode", "privkey", "-bits", "71", "-stats-interval", "0s"}); err == nil {
		t.Fatalf("expected parseFlags to reject non-positive stats interval")
	}
}

func TestParseFlagsAcceptsPrivKeyRangeSyntax(t *testing.T) {
	cfg, err := parseFlags([]string{"-mode", "privkey", "-bits", "248-256", "-R"})
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}

	if cfg.bits != 0 {
		t.Fatalf("expected exact bits to be unset for range syntax, got %d", cfg.bits)
	}
	if cfg.bitsStart != 248 || cfg.bitsEnd != 256 {
		t.Fatalf("unexpected range: %d-%d", cfg.bitsStart, cfg.bitsEnd)
	}
}

func TestParseFlagsRejectsZeroExactPrivKeyBits(t *testing.T) {
	if _, err := parseFlags([]string{"-mode", "privkey", "-bits", "0"}); err == nil {
		t.Fatalf("expected parseFlags to reject exact zero bits")
	}
}

func TestParseFlagsRejectsPrivKeyBitsWithTrailingText(t *testing.T) {
	if _, err := parseFlags([]string{"-mode", "privkey", "-bits", "71abc"}); err == nil {
		t.Fatalf("expected parseFlags to reject exact bits with trailing text")
	}
	if _, err := parseFlags([]string{"-mode", "privkey", "-bits", "248-256abc"}); err == nil {
		t.Fatalf("expected parseFlags to reject range bits with trailing text")
	}
}

func TestParseFlagsMnemonicDefaultsTo128Bits(t *testing.T) {
	cfg, err := parseFlags([]string{"-mode", "mnemonic", "-pp", ".\\paths.txt"})
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}

	if cfg.bits != 128 {
		t.Fatalf("unexpected mnemonic default bits: %d", cfg.bits)
	}
}

func TestParseFlagsMnemonicAcceptsStandardEntropyBits(t *testing.T) {
	cfg, err := parseFlags([]string{"-mode", "mnemonic", "-pp", ".\\paths.txt", "-bits", "160"})
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}

	if cfg.bits != 160 {
		t.Fatalf("unexpected mnemonic bits: %d", cfg.bits)
	}
}

func TestGenerateRandomPrivKeyHonorsBitSize(t *testing.T) {
	privKey, keyBytes, err := generateRandomPrivKey(8)
	if err != nil {
		t.Fatalf("generateRandomPrivKey returned error: %v", err)
	}
	if privKey == nil {
		t.Fatalf("expected privKey to be generated")
	}

	value := new(big.Int).SetBytes(keyBytes)
	if value.BitLen() != 8 {
		t.Fatalf("unexpected bit length: got %d want 8", value.BitLen())
	}
	if value.Cmp(big.NewInt(128)) < 0 || value.Cmp(big.NewInt(256)) >= 0 {
		t.Fatalf("random value %s outside expected 8-bit range", value)
	}
}

func TestGenerateRandomPrivKeyInRangeHonorsBounds(t *testing.T) {
	cfg := &config{bitsStart: 8, bitsEnd: 10}
	privKey, keyBytes, err := generateRandomPrivKeyInRange(cfg)
	if err != nil {
		t.Fatalf("generateRandomPrivKeyInRange returned error: %v", err)
	}
	if privKey == nil {
		t.Fatalf("expected privKey to be generated")
	}

	value := new(big.Int).SetBytes(keyBytes)
	min := new(big.Int).Lsh(big.NewInt(1), 8)
	max := new(big.Int).Lsh(big.NewInt(1), 10)
	if value.Cmp(min) < 0 || value.Cmp(max) >= 0 {
		t.Fatalf("random value %s outside expected range [%s, %s)", value, min, max)
	}
}
