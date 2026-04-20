package worker

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"crypto-audit/internal/btc"
	"crypto-audit/internal/derivation"
	"crypto-audit/internal/evm"
	secporbit "crypto-audit/internal/secp"
	"crypto-audit/pkg/targets"
)

// ScanMode defines the scanning mode
type ScanMode int

const (
	ModeMnemonic ScanMode = iota
	ModePrivKey
)

// ScanJob represents a single scan job
type ScanJob struct {
	PrivKey       *secp256k1.PrivateKey
	PubKey        *btcec.PublicKey
	Path          *derivation.DerivationPath
	Seed          []byte
	Source        string
	EmitUnmatched bool
	JobType       ScanMode
	JobID         uint64
}

// ScanResult represents a scan result
type ScanResult struct {
	JobID        uint64
	BTCAddresses *btc.BTCAddressSet
	EVMAddress   string
	PrivateKey   string
	Path         string
	Source       string
	Variant      string
	Matched      bool
	MatchType    string // "BTC" or "EVM"
	Error        string
}

// WorkerPool manages concurrent scanning workers
type WorkerPool struct {
	numWorkers         int
	jobs               chan ScanJob
	results            chan ScanResult
	targets            *targets.TargetStore
	stats              *ScanStats
	enableEndomorphism bool
	wg                 sync.WaitGroup
}

// ScanStats tracks scanning statistics
type ScanStats struct {
	KeysScanned  uint64
	MatchesFound uint64
}

// NewWorkerPool creates a new worker pool
func NewWorkerPool(targets *targets.TargetStore) *WorkerPool {
	return NewWorkerPoolWithWorkers(targets, runtime.NumCPU())
}

// NewWorkerPoolWithWorkers creates a worker pool with an explicit worker count.
func NewWorkerPoolWithWorkers(targets *targets.TargetStore, numWorkers int) *WorkerPool {
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
	}
	return &WorkerPool{
		numWorkers: numWorkers,
		jobs:       make(chan ScanJob, numWorkers*100),
		results:    make(chan ScanResult, numWorkers*100),
		targets:    targets,
		stats:      &ScanStats{},
	}
}

// Start starts all workers in the pool
func (wp *WorkerPool) Start() {
	for i := 0; i < wp.numWorkers; i++ {
		wp.wg.Add(1)
		go wp.worker()
	}
}

// worker is the main worker function
func (wp *WorkerPool) worker() {
	defer wp.wg.Done()

	for job := range wp.jobs {
		results, scanned, matches := wp.processJob(job)
		atomic.AddUint64(&wp.stats.KeysScanned, scanned)
		atomic.AddUint64(&wp.stats.MatchesFound, matches)
		for _, result := range results {
			wp.results <- result
		}
	}
}

// processJob processes a single scan job
func (wp *WorkerPool) processJob(job ScanJob) ([]ScanResult, uint64, uint64) {
	baseResult := ScanResult{
		JobID:   job.JobID,
		Source:  job.Source,
		Matched: false,
	}
	if job.Path != nil {
		baseResult.Path = job.Path.String()
	}

	var pubKey *btcec.PublicKey
	var privKey *btcec.PrivateKey

	switch job.JobType {
	case ModeMnemonic:
		if job.Path == nil {
			return []ScanResult{scanErrorResult(baseResult, "missing derivation path")}, 0, 0
		}

		// Derive key from mnemonic seed
		masterKey, err := derivation.DeriveFromSeed(job.Seed)
		if err != nil {
			return []ScanResult{scanErrorResult(baseResult, "derive master key: "+err.Error())}, 0, 0
		}

		derivedKey, err := derivation.DeriveKeyAtPath(masterKey, job.Path)
		if err != nil {
			return []ScanResult{scanErrorResult(baseResult, "derive path: "+err.Error())}, 0, 0
		}

		// Convert secp256k1 to btcec format
		privKeyBytes := derivedKey.Key.Serialize()
		privKey, _ = btcec.PrivKeyFromBytes(privKeyBytes)
		pubKey = privKey.PubKey()

	case ModePrivKey:
		if job.PrivKey == nil {
			return []ScanResult{scanErrorResult(baseResult, "missing private key")}, 0, 0
		}

		// Use private key directly
		privKey, _ = btcec.PrivKeyFromBytes(job.PrivKey.Serialize())
		pubKey = job.PubKey
		if pubKey == nil {
			pubKey = privKey.PubKey()
		}
	default:
		return []ScanResult{scanErrorResult(baseResult, "unsupported scan mode")}, 0, 0
	}

	candidates, err := wp.expandCandidates(privKey, pubKey)
	if err != nil {
		candidates = []scanCandidate{{
			label:   "base",
			privKey: privKey,
			pubKey:  pubKey,
		}}
	}

	results := make([]ScanResult, 0, len(candidates))
	preview := baseResult
	havePreview := false
	var matches uint64

	for index, candidate := range candidates {
		result := baseResult
		if wp.enableEndomorphism {
			result.Variant = candidate.label
		}

		btcAddrs, err := btc.GenerateAddressHashes(candidate.pubKey)
		if err != nil {
			continue
		}

		evmHash, err := evm.GenerateAddressHash(candidate.pubKey)
		if err != nil {
			continue
		}

		if wp.targets.CheckBTCPubKeyHash(btcAddrs.PubKeyHash) ||
			wp.targets.CheckBTCScriptHash(btcAddrs.ScriptHash) {
			result.Matched = true
			result.MatchType = "BTC"
		}

		if wp.targets.CheckEVMHash(evmHash) {
			result.Matched = true
			result.MatchType = "EVM"
		}

		if !havePreview && job.EmitUnmatched && index == 0 {
			if err := populateDisplayResult(&result, candidate, btcAddrs, evmHash); err != nil {
				continue
			}
			preview = result
			havePreview = true
		}

		if result.Matched {
			if err := populateDisplayResult(&result, candidate, btcAddrs, evmHash); err != nil {
				continue
			}
			matches++
			results = append(results, result)
		}
	}

	if len(results) == 0 {
		if havePreview {
			return []ScanResult{preview}, uint64(len(candidates)), 0
		}
		return nil, uint64(len(candidates)), 0
	}

	return results, uint64(len(candidates)), matches
}

// Submit submits a job to the worker pool
func (wp *WorkerPool) Submit(job ScanJob) {
	wp.jobs <- job
}

// SubmitContext submits a job unless the context has been cancelled.
func (wp *WorkerPool) SubmitContext(ctx context.Context, job ScanJob) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case wp.jobs <- job:
		return nil
	}
}

// Results returns the results channel
func (wp *WorkerPool) Results() <-chan ScanResult {
	return wp.results
}

// Stop stops all workers
func (wp *WorkerPool) Stop() {
	close(wp.jobs)
	wp.wg.Wait()
	close(wp.results)
}

// Stats returns current statistics
func (wp *WorkerPool) Stats() *ScanStats {
	return wp.stats
}

// SubmitBatch submits multiple jobs efficiently
func (wp *WorkerPool) SubmitBatch(jobs []ScanJob) {
	for _, job := range jobs {
		wp.Submit(job)
	}
}

// WorkerCount returns the number of workers
func (wp *WorkerPool) WorkerCount() int {
	return wp.numWorkers
}

func (wp *WorkerPool) EnableEndomorphism(enabled bool) {
	wp.enableEndomorphism = enabled
}

type scanCandidate struct {
	label   string
	privKey *btcec.PrivateKey
	pubKey  *btcec.PublicKey
}

func (wp *WorkerPool) expandCandidates(privKey *btcec.PrivateKey, pubKey *btcec.PublicKey) ([]scanCandidate, error) {
	if !wp.enableEndomorphism {
		return []scanCandidate{{
			label:   "base",
			privKey: privKey,
			pubKey:  pubKey,
		}}, nil
	}

	orbit, err := secporbit.SixWayOrbitWithPublicKey(privKey, pubKey)
	if err != nil {
		return nil, err
	}

	candidates := make([]scanCandidate, 0, len(orbit))
	for _, member := range orbit {
		candidates = append(candidates, scanCandidate{
			label:   member.Label,
			privKey: member.PrivKey,
			pubKey:  member.PubKey,
		})
	}
	return candidates, nil
}

func populateDisplayResult(result *ScanResult, candidate scanCandidate, btcAddrs *btc.BTCAddressSet, evmHash [20]byte) error {
	if err := btc.PopulateEncodedAddresses(btcAddrs, btc.MainNetParams()); err != nil {
		return err
	}

	result.BTCAddresses = btcAddrs
	result.EVMAddress = evm.FormatAddressHash(evmHash)
	result.PrivateKey = evm.PrivateKeyToHex(candidate.privKey)
	return nil
}

func scanErrorResult(base ScanResult, message string) ScanResult {
	base.Error = fmt.Sprintf("scan job %d: %s", base.JobID, message)
	return base
}
