package cli

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"crypto-audit/internal/bip39"
	"crypto-audit/internal/derivation"
	"crypto-audit/internal/hash160conv"
	internalsecp "crypto-audit/internal/secp"
	"crypto-audit/internal/worker"
	"crypto-audit/pkg/targets"
)

type config struct {
	mode          string
	mnemonic      string
	passphrase    string
	bitsSpec      string
	bits          int
	bitsStart     int
	bitsEnd       int
	randomStart   bool
	endomorphism  bool
	pathFile      string
	inputFile     string
	outputFile    string
	inputFiles    []string
	threads       int
	showStats     bool
	statsInterval time.Duration
}

type progressTracker struct {
	current atomic.Value
}

type progressState struct {
	kind  string
	value string
}

type statsRenderer struct {
	mu      sync.Mutex
	lastLen int
}

// Run parses CLI flags and runs the scanner.
func Run(args []string) error {
	log.SetFlags(0)

	cfg, err := parseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if cfg.mode == "convert" {
		return runConvert(cfg)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	targetStore := targets.NewTargetStore()
	if err := loadTargets(targetStore, cfg); err != nil {
		return err
	}

	var allPaths []*derivation.DerivationPath
	if cfg.mode == "mnemonic" {
		allPaths, err = loadPaths(cfg.pathFile)
		if err != nil {
			return err
		}
	}

	numWorkers := cfg.threads
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
	}
	hasTargets := targetStore.BTCTargetCount() != 0 ||
		targetStore.EVMTargetCount() != 0 ||
		targetStore.Hash160TargetCount() != 0
	printAll := cfg.mode == "mnemonic" && cfg.mnemonic != "" && !hasTargets

	log.Printf("mode=%s threads=%d", cfg.mode, numWorkers)
	if cfg.endomorphism {
		log.Printf("endomorphism: enabled (6-way orbit)")
	}
	if cfg.mode == "mnemonic" {
		log.Printf("derivation paths loaded: %d", len(allPaths))
	}
	if cfg.inputFile != "" {
		if strings.EqualFold(filepath.Ext(cfg.inputFile), ".bin") {
			log.Printf("targets: hash160=%d", targetStore.Hash160TargetCount())
		} else {
			log.Printf(
				"targets: btc=%d evm=%d hash160=%d",
				targetStore.BTCTargetCount(),
				targetStore.EVMTargetCount(),
				targetStore.Hash160TargetCount(),
			)
		}
	} else {
		log.Printf("no input file loaded; scanning will continue, but matches will not be found")
	}
	if cfg.outputFile != "" && hasTargets {
		log.Printf("matches file: %s", cfg.outputFile)
	}

	matchOutputFile := cfg.outputFile
	if !hasTargets {
		matchOutputFile = ""
	}
	matchWriter, err := openMatchWriter(matchOutputFile)
	if err != nil {
		return err
	}
	if matchWriter != nil {
		defer matchWriter.Close()
	}

	pool := worker.NewWorkerPoolWithWorkers(targetStore, numWorkers)
	pool.EnableEndomorphism(cfg.endomorphism)
	pool.Start()
	tracker := &progressTracker{}
	renderer := &statsRenderer{}

	done := make(chan struct{})
	var statsWG sync.WaitGroup
	if cfg.showStats {
		statsWG.Add(1)
		go func() {
			defer statsWG.Done()
			printStats(done, pool.Stats(), tracker, renderer, time.Now(), cfg.statsInterval)
		}()
	}

	var resultsWG sync.WaitGroup
	resultsWG.Add(1)
	go func() {
		defer resultsWG.Done()
		for result := range pool.Results() {
			if result.Error != "" {
				if cfg.showStats {
					renderer.Clear()
				}
				logResult(result)
				continue
			}
			if result.Matched || printAll {
				if cfg.showStats {
					renderer.Clear()
				}
				logResult(result)
				if result.Matched {
					if err := writeResult(matchWriter, result); err != nil {
						log.Printf("write match to %q: %v", cfg.outputFile, err)
					}
				}
			}
		}
	}()

	if err := submitJobs(ctx, pool, cfg, allPaths, tracker, printAll); err != nil && !errors.Is(err, context.Canceled) {
		close(done)
		pool.Stop()
		resultsWG.Wait()
		statsWG.Wait()
		return err
	}

	pool.Stop()
	close(done)
	resultsWG.Wait()
	statsWG.Wait()
	if cfg.showStats {
		renderer.Clear()
	}

	stats := pool.Stats()
	log.Printf(
		"scan complete: scanned=%d matches=%d",
		atomic.LoadUint64(&stats.KeysScanned),
		atomic.LoadUint64(&stats.MatchesFound),
	)

	return nil
}

func parseFlags(args []string) (*config, error) {
	cfg := &config{
		mode:          "mnemonic",
		bitsSpec:      "",
		bits:          0,
		bitsStart:     248,
		bitsEnd:       256,
		outputFile:    "",
		showStats:     true,
		statsInterval: 5 * time.Second,
	}

	fs := flag.NewFlagSet("crypto-audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&cfg.mode, "mode", cfg.mode, "Mode: mnemonic, privkey, or convert")
	fs.StringVar(&cfg.mnemonic, "mnemonic", cfg.mnemonic, "BIP-39 mnemonic to derive from in mnemonic mode")
	fs.StringVar(&cfg.passphrase, "passphrase", cfg.passphrase, "Optional BIP-39 passphrase")
	fs.StringVar(&cfg.bitsSpec, "bits", cfg.bitsSpec, "Mnemonic entropy bits in mnemonic mode (128/160/192/224/256), or privkey exact/range syntax like 71 or 248-256")
	fs.IntVar(&cfg.bitsStart, "bits-start", cfg.bitsStart, "Starting bit position for privkey mode")
	fs.IntVar(&cfg.bitsEnd, "bits-end", cfg.bitsEnd, "Ending bit position for privkey mode")
	fs.BoolVar(&cfg.randomStart, "R", cfg.randomStart, "Generate random privkeys inside the exact -bits range in privkey mode")
	fs.BoolVar(&cfg.endomorphism, "e", cfg.endomorphism, "Enable secp256k1 endomorphism expansion (6-way orbit)")
	fs.StringVar(&cfg.pathFile, "pp", cfg.pathFile, "Path to a .txt file with derivation paths")
	fs.StringVar(&cfg.inputFile, "i", cfg.inputFile, "Path to target file, or multiple .txt files in convert mode separated by , or ;")
	fs.StringVar(&cfg.outputFile, "o", cfg.outputFile, "Output file path (Found.txt by default in scan modes, .bin target file in convert mode)")
	fs.IntVar(&cfg.threads, "t", cfg.threads, "Number of threads (default: NumCPU)")
	fs.IntVar(&cfg.threads, "threads", cfg.threads, "Number of threads (default: NumCPU)")
	fs.BoolVar(&cfg.showStats, "stats", cfg.showStats, "Show periodic statistics")
	fs.DurationVar(&cfg.statsInterval, "stats-interval", cfg.statsInterval, "Statistics print interval")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s [flags]\n\n", fs.Name())
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if cfg.statsInterval <= 0 {
		return nil, fmt.Errorf("invalid -stats-interval %s: must be greater than 0", cfg.statsInterval)
	}

	if cfg.mode != "mnemonic" && cfg.mode != "privkey" && cfg.mode != "convert" {
		return nil, fmt.Errorf("invalid mode %q: expected mnemonic, privkey, or convert", cfg.mode)
	}
	cfg.inputFiles = splitInputFiles(cfg.inputFile)

	if cfg.mode == "convert" {
		if len(cfg.inputFiles) == 0 {
			return nil, fmt.Errorf("flag -i is required in convert mode")
		}
		if strings.TrimSpace(cfg.outputFile) == "" {
			return nil, fmt.Errorf("flag -o is required in convert mode")
		}
		if !strings.EqualFold(filepath.Ext(cfg.outputFile), ".bin") {
			return nil, fmt.Errorf("convert mode output must be a .bin file")
		}
		if cfg.mnemonic != "" || cfg.passphrase != "" || cfg.pathFile != "" || cfg.bitsSpec != "" || cfg.bits != 0 || cfg.randomStart || cfg.endomorphism {
			return nil, fmt.Errorf("convert mode does not use mnemonic, passphrase, -pp, -bits, -R, or -e")
		}
		return cfg, nil
	}

	if cfg.outputFile == "" {
		cfg.outputFile = "Found.txt"
	}
	if len(cfg.inputFiles) > 1 {
		return nil, fmt.Errorf("scan modes accept only one target file in -i; use convert mode for multiple input lists")
	}
	if cfg.mode == "mnemonic" && cfg.pathFile == "" {
		return nil, fmt.Errorf("flag -pp is required in mnemonic mode")
	}
	if err := resolveBitsConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.mode == "mnemonic" {
		if _, err := bip39.WordCountForEntropyBits(cfg.bits); err != nil {
			return nil, err
		}
	}
	if cfg.mnemonic != "" {
		if err := bip39.ValidateMnemonic(cfg.mnemonic); err != nil {
			return nil, fmt.Errorf("invalid mnemonic: %w", err)
		}
	}

	return cfg, nil
}

func loadTargets(targetStore *targets.TargetStore, cfg *config) error {
	if cfg.inputFile != "" {
		if err := targetStore.LoadAddressesFromFile(cfg.inputFile); err != nil {
			return fmt.Errorf("load input addresses: %w", err)
		}
	}

	return nil
}

func runConvert(cfg *config) error {
	stats, err := hash160conv.ConvertFiles(cfg.inputFiles, cfg.outputFile)
	if err != nil {
		return err
	}

	log.Printf(
		"convert complete: lines=%d skipped=%d btc=%d evm=%d hash160=%d bytes=%d output=%s",
		stats.LinesConverted,
		stats.SkippedLines,
		stats.BTCAddresses,
		stats.EVMAddresses,
		stats.Hash160Lines,
		stats.OutputBytes,
		cfg.outputFile,
	)
	if stats.SkippedLines > 0 {
		log.Printf("convert skipped invalid lines: %s", strings.Join(stats.InvalidLines, "; "))
	}
	return nil
}

func loadPaths(pathFile string) ([]*derivation.DerivationPath, error) {
	file, err := os.Open(pathFile)
	if err != nil {
		return nil, fmt.Errorf("open path file: %w", err)
	}
	defer file.Close()

	var parts []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		parts = append(parts, raw)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read path file: %w", err)
	}

	paths := make([]*derivation.DerivationPath, 0, len(parts))

	for _, raw := range parts {
		pathRange, err := derivation.ParsePathRange(raw)
		if err != nil {
			return nil, fmt.Errorf("parse path %q: %w", raw, err)
		}

		paths = append(paths, pathRange.GeneratePaths()...)
	}

	if len(paths) == 0 {
		return nil, fmt.Errorf("no derivation paths configured")
	}

	return paths, nil
}

func submitJobs(ctx context.Context, pool *worker.WorkerPool, cfg *config, paths []*derivation.DerivationPath, tracker *progressTracker, emitUnmatched bool) error {
	switch cfg.mode {
	case "mnemonic":
		return submitMnemonicJobs(ctx, pool, cfg, paths, tracker, emitUnmatched)
	case "privkey":
		return submitPrivKeyJobs(ctx, pool, cfg, tracker, emitUnmatched)
	default:
		return fmt.Errorf("unsupported mode %q", cfg.mode)
	}
}

func submitMnemonicJobs(ctx context.Context, pool *worker.WorkerPool, cfg *config, paths []*derivation.DerivationPath, tracker *progressTracker, emitUnmatched bool) error {
	var jobID uint64
	if cfg.mnemonic != "" {
		tracker.SetCurrent("mnemonic", cfg.mnemonic)
		return submitMnemonic(ctx, pool, cfg, paths, cfg.mnemonic, &jobID, emitUnmatched)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		mnemonic, err := bip39.GenerateMnemonicFromBits(cfg.bits)
		if err != nil {
			return fmt.Errorf("generate mnemonic: %w", err)
		}
		tracker.SetCurrent("mnemonic", mnemonic)

		if err := submitMnemonic(ctx, pool, cfg, paths, mnemonic, &jobID, emitUnmatched); err != nil {
			return err
		}
	}
}

func submitMnemonic(ctx context.Context, pool *worker.WorkerPool, cfg *config, paths []*derivation.DerivationPath, mnemonic string, jobID *uint64, emitUnmatched bool) error {
	seed := bip39.MnemonicToSeed(mnemonic, cfg.passphrase)
	for _, path := range paths {
		if err := pool.SubmitContext(ctx, worker.ScanJob{
			Seed:          seed,
			Path:          path,
			Source:        mnemonic,
			EmitUnmatched: emitUnmatched,
			JobType:       worker.ModeMnemonic,
			JobID:         *jobID,
		}); err != nil {
			return err
		}
		*jobID = *jobID + 1
	}

	return nil
}

func submitPrivKeyJobs(ctx context.Context, pool *worker.WorkerPool, cfg *config, tracker *progressTracker, emitUnmatched bool) error {
	var jobID uint64

	if cfg.randomStart {
		log.Printf("privkey scan uses random values in bit range %d-%d", cfg.bitsStart, cfg.bitsEnd)
		return submitRandomPrivKeyJobs(ctx, pool, cfg, tracker, &jobID, emitUnmatched)
	}

	start, end := resolvePrivKeyRange(cfg)
	current := new(big.Int).Set(start)
	keyBytes := make([]byte, 32)
	current.FillBytes(keyBytes)

	pubKeys, err := internalsecp.NewSequentialPublicKeyGenerator(keyBytes)
	if err != nil {
		return fmt.Errorf("prepare sequential pubkeys: %w", err)
	}

	for current.Cmp(end) < 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		current.FillBytes(keyBytes)
		tracker.SetCurrent("privkey", hex.EncodeToString(keyBytes))

		if err := pool.SubmitContext(ctx, worker.ScanJob{
			PrivKey:       secp256k1.PrivKeyFromBytes(keyBytes),
			PubKey:        pubKeys.NextPublicKey(),
			EmitUnmatched: emitUnmatched,
			JobType:       worker.ModePrivKey,
			JobID:         jobID,
		}); err != nil {
			return err
		}

		jobID++
		current.Add(current, big.NewInt(1))
	}

	return nil
}

func submitRandomPrivKeyJobs(ctx context.Context, pool *worker.WorkerPool, cfg *config, tracker *progressTracker, jobID *uint64, emitUnmatched bool) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		privKey, keyBytes, err := generateRandomPrivKeyInRange(cfg)
		if err != nil {
			return err
		}
		tracker.SetCurrent("privkey", hex.EncodeToString(keyBytes))

		if err := pool.SubmitContext(ctx, worker.ScanJob{
			PrivKey:       privKey,
			EmitUnmatched: emitUnmatched,
			JobType:       worker.ModePrivKey,
			JobID:         *jobID,
		}); err != nil {
			return err
		}

		*jobID = *jobID + 1
	}

	return nil
}

func printStats(done <-chan struct{}, stats *worker.ScanStats, tracker *progressTracker, renderer *statsRenderer, start time.Time, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			scanned := atomic.LoadUint64(&stats.KeysScanned)
			matches := atomic.LoadUint64(&stats.MatchesFound)
			elapsed := time.Since(start)
			rate := 0.0
			if elapsed > 0 {
				rate = float64(scanned) / elapsed.Seconds()
			}

			parts := []string{
				fmt.Sprintf("scanned: %d", scanned),
				fmt.Sprintf("matches: %d", matches),
				fmt.Sprintf("speed: %.2f/sec", rate),
				fmt.Sprintf("elapsed: %s", elapsed.Truncate(time.Second)),
			}
			if current := tracker.Current(); current.kind != "" && current.value != "" {
				parts = append(parts, fmt.Sprintf("%s: %s", current.kind, truncatePreview(current.value, 80)))
			}
			renderer.Render("[stats] " + strings.Join(parts, " | "))
		}
	}
}

func resolvePrivKeyRange(cfg *config) (*big.Int, *big.Int) {
	if cfg.bits > 0 {
		start := new(big.Int).Lsh(big.NewInt(1), uint(cfg.bits-1))
		end := new(big.Int).Lsh(big.NewInt(1), uint(cfg.bits))
		return start, end
	}

	start := new(big.Int).Lsh(big.NewInt(1), uint(cfg.bitsStart))
	end := new(big.Int).Lsh(big.NewInt(1), uint(cfg.bitsEnd))
	return start, end
}

func generateRandomPrivKey(bits int) (*secp256k1.PrivateKey, []byte, error) {
	start := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	span := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	offset, err := cryptorand.Int(cryptorand.Reader, span)
	if err != nil {
		return nil, nil, fmt.Errorf("generate random privkey: %w", err)
	}

	candidate := new(big.Int).Add(start, offset)
	keyBytes := make([]byte, 32)
	candidate.FillBytes(keyBytes)
	return secp256k1.PrivKeyFromBytes(keyBytes), keyBytes, nil
}

func generateRandomPrivKeyInRange(cfg *config) (*secp256k1.PrivateKey, []byte, error) {
	if cfg.bits > 0 {
		return generateRandomPrivKey(cfg.bits)
	}

	start, end := resolvePrivKeyRange(cfg)
	span := new(big.Int).Sub(end, start)
	offset, err := cryptorand.Int(cryptorand.Reader, span)
	if err != nil {
		return nil, nil, fmt.Errorf("generate random privkey in range: %w", err)
	}

	candidate := new(big.Int).Add(start, offset)
	keyBytes := make([]byte, 32)
	candidate.FillBytes(keyBytes)
	return secp256k1.PrivKeyFromBytes(keyBytes), keyBytes, nil
}

func openMatchWriter(path string) (*os.File, error) {
	if path == "" {
		return nil, nil
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open output file %q: %w", path, err)
	}

	return file, nil
}

func writeResult(file *os.File, result worker.ScanResult) error {
	if file == nil {
		return nil
	}

	if _, err := file.WriteString(formatResult(result)); err != nil {
		return err
	}

	return nil
}

func logResult(result worker.ScanResult) {
	for _, line := range strings.Split(strings.TrimSuffix(formatResult(result), "\n"), "\n") {
		log.Printf("%s", line)
	}
}

func formatResult(result worker.ScanResult) string {
	var builder strings.Builder

	if result.Matched {
		fmt.Fprintf(&builder, "match found: type=%s job=%d\n", result.MatchType, result.JobID)
	} else if result.Error != "" {
		fmt.Fprintf(&builder, "scan error: job=%d\n", result.JobID)
	} else {
		fmt.Fprintf(&builder, "derived: job=%d\n", result.JobID)
	}
	if result.Source != "" {
		fmt.Fprintf(&builder, "  mnemonic: %s\n", result.Source)
	}
	if result.Path != "" {
		fmt.Fprintf(&builder, "  path: %s\n", result.Path)
	}
	if result.Variant != "" {
		fmt.Fprintf(&builder, "  variant: %s\n", result.Variant)
	}
	if result.BTCAddresses != nil {
		fmt.Fprintf(&builder, "  btc legacy: %s\n", result.BTCAddresses.Legacy)
		fmt.Fprintf(&builder, "  btc segwit: %s\n", result.BTCAddresses.SegWit)
		fmt.Fprintf(&builder, "  btc bech32: %s\n", result.BTCAddresses.NativeSegWit)
	}
	if result.EVMAddress != "" {
		fmt.Fprintf(&builder, "  evm: %s\n", result.EVMAddress)
	}
	if result.PrivateKey != "" {
		fmt.Fprintf(&builder, "  private key: %s\n", result.PrivateKey)
	}
	if result.Error != "" {
		fmt.Fprintf(&builder, "  error: %s\n", result.Error)
	}
	builder.WriteByte('\n')

	return builder.String()
}

func (pt *progressTracker) SetCurrent(kind string, value string) {
	pt.current.Store(progressState{kind: kind, value: value})
}

func (pt *progressTracker) Current() progressState {
	current := pt.current.Load()
	if current == nil {
		return progressState{}
	}

	return current.(progressState)
}

func truncatePreview(value string, limit int) string {
	if len(value) <= limit {
		return value
	}

	return value[:limit-3] + "..."
}

func (sr *statsRenderer) Render(line string) {
	sr.mu.Lock()
	defer sr.mu.Unlock()

	padding := ""
	if len(line) < sr.lastLen {
		padding = strings.Repeat(" ", sr.lastLen-len(line))
	}
	fmt.Fprintf(os.Stderr, "\r%s%s", line, padding)
	sr.lastLen = len(line)
}

func (sr *statsRenderer) Clear() {
	sr.mu.Lock()
	defer sr.mu.Unlock()

	if sr.lastLen == 0 {
		return
	}

	fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", sr.lastLen))
	sr.lastLen = 0
}

func resolveBitsConfig(cfg *config) error {
	if cfg.mode == "mnemonic" {
		if cfg.bitsSpec == "" {
			cfg.bits = 128
			return nil
		}

		bits, err := parseExactBits(cfg.bitsSpec)
		if err != nil {
			return fmt.Errorf("invalid mnemonic -bits %q: expected 128, 160, 192, 224, or 256", cfg.bitsSpec)
		}
		if !bip39.IsSupportedEntropyBits(bits) {
			return fmt.Errorf("invalid mnemonic bits %d: expected 128, 160, 192, 224, or 256", bits)
		}
		cfg.bits = bits
		return nil
	}

	if cfg.randomStart && cfg.mode != "privkey" {
		return fmt.Errorf("flag -R is supported only in privkey mode")
	}

	if cfg.bitsSpec != "" {
		exactBits, startBits, endBits, err := parsePrivKeyBitsSpec(cfg.bitsSpec)
		if err != nil {
			return err
		}
		cfg.bits = exactBits
		cfg.bitsStart = startBits
		cfg.bitsEnd = endBits
	}

	if cfg.bits < 0 || cfg.bits > 256 {
		return fmt.Errorf("invalid bits value %d", cfg.bits)
	}
	if cfg.bits == 0 {
		if cfg.bitsStart < 0 || cfg.bitsEnd < 0 || cfg.bitsStart >= cfg.bitsEnd || cfg.bitsEnd > 256 {
			return fmt.Errorf("invalid bit range %d..%d", cfg.bitsStart, cfg.bitsEnd)
		}
	}
	return nil
}

func parseExactBits(raw string) (int, error) {
	bits, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, err
	}
	return bits, nil
}

func parsePrivKeyBitsSpec(raw string) (int, int, int, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "-") {
		startRaw, endRaw, ok := strings.Cut(raw, "-")
		if !ok {
			return 0, 0, 0, fmt.Errorf("invalid privkey -bits %q: expected exact bits like 71 or range like 248-256", raw)
		}
		startBits, err := parseExactBits(startRaw)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid privkey -bits %q: expected exact bits like 71 or range like 248-256", raw)
		}
		endBits, err := parseExactBits(endRaw)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("invalid privkey -bits %q: expected exact bits like 71 or range like 248-256", raw)
		}
		if startBits < 0 || endBits < 0 || startBits >= endBits || endBits > 256 {
			return 0, 0, 0, fmt.Errorf("invalid privkey -bits range %q: expected 0 <= start < end <= 256", raw)
		}
		return 0, startBits, endBits, nil
	}

	bits, err := parseExactBits(raw)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid privkey -bits %q: expected exact bits like 71 or range like 248-256", raw)
	}
	if bits <= 0 || bits > 256 {
		return 0, 0, 0, fmt.Errorf("invalid privkey -bits %q: exact bits must be 1..256", raw)
	}
	return bits, 0, 0, nil
}

func splitInputFiles(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';'
	})

	files := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		files = append(files, part)
	}

	return files
}
