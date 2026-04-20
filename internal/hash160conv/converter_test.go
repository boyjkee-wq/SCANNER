package hash160conv

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestConvertFilesMergesBTCAndEVMLists(t *testing.T) {
	tempDir := t.TempDir()

	btcInput := filepath.Join(tempDir, "btc.txt")
	evmInput := filepath.Join(tempDir, "evm.txt")
	output := filepath.Join(tempDir, "targets.bin")

	if err := os.WriteFile(btcInput, []byte("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA\n"), 0o644); err != nil {
		t.Fatalf("write btc input: %v", err)
	}
	if err := os.WriteFile(evmInput, []byte("0x030821f53C79461511bCf64367eCc9D013060408\n"), 0o644); err != nil {
		t.Fatalf("write evm input: %v", err)
	}

	stats, err := ConvertFiles([]string{btcInput, evmInput}, output)
	if err != nil {
		t.Fatalf("ConvertFiles returned error: %v", err)
	}

	if stats.InputFiles != 2 {
		t.Fatalf("unexpected input file count: got %d want 2", stats.InputFiles)
	}
	if stats.LinesConverted != 2 {
		t.Fatalf("unexpected converted count: got %d want 2", stats.LinesConverted)
	}
	if stats.BTCAddresses != 1 || stats.EVMAddresses != 1 || stats.Hash160Lines != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if len(got) != 40 {
		t.Fatalf("unexpected output size: got %d want 40", len(got))
	}

	wantBTC, err := hex.DecodeString("d986ed01b7a22225a70edbf2ba7cfb63a15cb3aa")
	if err != nil {
		t.Fatalf("decode btc hash: %v", err)
	}
	wantEVM, err := hex.DecodeString("030821f53c79461511bcf64367ecc9d013060408")
	if err != nil {
		t.Fatalf("decode evm hash: %v", err)
	}

	if string(got[:20]) != string(wantBTC) {
		t.Fatalf("unexpected first hash")
	}
	if string(got[20:]) != string(wantEVM) {
		t.Fatalf("unexpected second hash")
	}
}

func TestConvertFilesAcceptsPlainHash160Lines(t *testing.T) {
	tempDir := t.TempDir()
	input := filepath.Join(tempDir, "hashes.txt")
	output := filepath.Join(tempDir, "hashes.bin")

	content := "00112233445566778899aabbccddeeff00112233\n# comment\n\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	stats, err := ConvertFiles([]string{input}, output)
	if err != nil {
		t.Fatalf("ConvertFiles returned error: %v", err)
	}
	if stats.Hash160Lines != 1 || stats.LinesConverted != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	want, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233")
	if string(got) != string(want) {
		t.Fatalf("unexpected output bytes")
	}
}

func TestConvertFilesSkipsInvalidLines(t *testing.T) {
	tempDir := t.TempDir()
	input := filepath.Join(tempDir, "mixed.txt")
	output := filepath.Join(tempDir, "targets.bin")

	content := "not an address\n00112233445566778899aabbccddeeff00112233\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	stats, err := ConvertFiles([]string{input}, output)
	if err != nil {
		t.Fatalf("ConvertFiles returned error: %v", err)
	}
	if stats.LinesConverted != 1 || stats.SkippedLines != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(stats.InvalidLines) != 1 {
		t.Fatalf("expected one invalid line diagnostic, got %+v", stats.InvalidLines)
	}
}

func TestConvertFilesRejectsAllInvalidLines(t *testing.T) {
	tempDir := t.TempDir()
	input := filepath.Join(tempDir, "bad.txt")
	output := filepath.Join(tempDir, "targets.bin")

	if err := os.WriteFile(input, []byte("not an address\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	if _, err := ConvertFiles([]string{input}, output); err == nil {
		t.Fatalf("expected ConvertFiles to reject an all-invalid input")
	}
}
