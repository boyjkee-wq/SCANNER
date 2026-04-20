package hash160conv

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/btcsuite/btcd/btcutil"

	"crypto-audit/internal/btc"
	"crypto-audit/internal/hexutil"
)

type Stats struct {
	InputFiles     int
	LinesConverted int
	BTCAddresses   int
	EVMAddresses   int
	Hash160Lines   int
	SkippedLines   int
	InvalidLines   []string
	OutputBytes    int64
}

func ConvertFiles(inputPaths []string, outputPath string) (*Stats, error) {
	if len(inputPaths) == 0 {
		return nil, fmt.Errorf("no input files provided")
	}
	if strings.TrimSpace(outputPath) == "" {
		return nil, fmt.Errorf("no output file provided")
	}

	out, err := os.Create(outputPath)
	if err != nil {
		return nil, fmt.Errorf("create output: %w", err)
	}
	defer out.Close()

	stats := &Stats{InputFiles: len(inputPaths)}

	for _, inputPath := range inputPaths {
		if err := convertFile(inputPath, out, stats); err != nil {
			return nil, err
		}
	}
	if stats.LinesConverted == 0 && stats.SkippedLines > 0 {
		return nil, fmt.Errorf("no valid targets converted; skipped %d invalid lines: %s", stats.SkippedLines, strings.Join(stats.InvalidLines, "; "))
	}

	if err := out.Sync(); err != nil {
		return nil, fmt.Errorf("sync output: %w", err)
	}

	fileInfo, err := out.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat output: %w", err)
	}
	stats.OutputBytes = fileInfo.Size()

	return stats, nil
}

func convertFile(inputPath string, out *os.File, stats *Stats) error {
	in, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("open input %q: %w", inputPath, err)
	}
	defer in.Close()

	scanner := bufio.NewScanner(in)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		hash, kind, err := convertLine(line)
		if err != nil {
			stats.recordInvalidLine(inputPath, lineNo, err)
			continue
		}

		if _, err := out.Write(hash); err != nil {
			return fmt.Errorf("write output: %w", err)
		}

		stats.LinesConverted++
		switch kind {
		case "btc":
			stats.BTCAddresses++
		case "evm":
			stats.EVMAddresses++
		case "hash160":
			stats.Hash160Lines++
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan input %q: %w", inputPath, err)
	}

	return nil
}

func (s *Stats) recordInvalidLine(inputPath string, lineNo int, cause error) {
	s.SkippedLines++
	if len(s.InvalidLines) >= 5 {
		return
	}
	s.InvalidLines = append(s.InvalidLines, fmt.Sprintf("%s:%d: %v", inputPath, lineNo, cause))
}

func convertLine(line string) ([]byte, string, error) {
	switch {
	case looksLikeEVM(line):
		decoded, _ := hexutil.ParsePrefixedHex20(line)
		return decoded[:], "evm", nil
	case looksLikeHash160(line):
		decoded, _ := hexutil.ParseHex20(line)
		return decoded[:], "hash160", nil
	default:
		addr, err := btcutil.DecodeAddress(strings.TrimSpace(line), btc.MainNetParams())
		if err != nil {
			return nil, "", fmt.Errorf("decode BTC: %w", err)
		}
		hash := addr.ScriptAddress()
		if len(hash) != 20 {
			return nil, "", fmt.Errorf("unsupported BTC address: expected 20-byte payload")
		}
		return hash, "btc", nil
	}
}

func looksLikeEVM(value string) bool {
	_, ok := hexutil.ParsePrefixedHex20(value)
	return ok
}

func looksLikeHash160(value string) bool {
	_, ok := hexutil.ParseHex20(value)
	return ok && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
}
