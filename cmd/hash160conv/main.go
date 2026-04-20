package main

import (
	"fmt"
	"os"
	"strings"

	"crypto-audit/internal/hash160conv"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: %s <input.txt> <output.bin>\n", os.Args[0])
		os.Exit(2)
	}

	inputPath := os.Args[1]
	outputPath := os.Args[2]

	stats, err := hash160conv.ConvertFiles([]string{inputPath}, outputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	fmt.Printf("converted %d lines, skipped %d invalid (%d btc, %d evm, %d hash160) into %d bytes\n",
		stats.LinesConverted,
		stats.SkippedLines,
		stats.BTCAddresses,
		stats.EVMAddresses,
		stats.Hash160Lines,
		stats.OutputBytes,
	)
	if stats.SkippedLines > 0 {
		fmt.Fprintf(os.Stderr, "skipped invalid lines: %s\n", strings.Join(stats.InvalidLines, "; "))
	}
}
