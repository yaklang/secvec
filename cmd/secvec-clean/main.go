// Command secvec-clean harvests multi-source public security benchmarks, CDN .min.js
// hard negatives, clean code/docs/configs, and route-isolated bilateral HTTP flows,
// enforces zero-leakage holdout quarantine + 128d cosine deduplication, and runs
// 16-worker batched deepseek-flash-cyber precision auditing (confidence >= 0.90).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type CleanOptions struct {
	InputJSONL         string     `json:"input_jsonl,omitempty"`
	CustomOnly         bool       `json:"custom_only,omitempty"`
	Offline            bool       `json:"offline,omitempty"`
	IncludeDeepMining  bool       `json:"include_deep_mining,omitempty"`
	VerifyModel        string     `json:"verify_model,omitempty"`
	MinConfidence      float64    `json:"min_confidence"`
	RequireCWEMatch    bool       `json:"require_cwe_match"`
	CoresetDedup       bool       `json:"coreset_dedup"`
	CoresetInnerCos    float64    `json:"coreset_inner_cos"`
	CoresetBoundaryCos float64    `json:"coreset_boundary_cos"`
	verifyLLM          *LLMClient `json:"-"`
}

type FullCleaningReport struct {
	Timestamp     string       `json:"timestamp"`
	Model         string       `json:"model"`
	Options       CleanOptions `json:"options"`
	APICalls      int64        `json:"api_calls"`
	TotalTokens   int64        `json:"total_tokens"`
	CachedTokens  int64        `json:"cached_tokens"`
	ElapsedSec    float64      `json:"elapsed_sec"`
	PlanAPayloads *PlanAStats  `json:"plan_a_payloads,omitempty"`
	PlanBFlows    *PlanBStats  `json:"plan_b_flows,omitempty"`
}

func main() {
	mode := flag.String("mode", "all", "Execution mode: all | plan-a | plan-b | ingest | mine | mine-deep | mine-shadow | gen-wire | audit-train")
	repoRoot := flag.String("repo", ".", "Path to secvec repository root")
	cacheDir := flag.String("cache-dir", filepath.Join(".cache", "corpora"), "Directory for local cleaned JSONL corpora & resumable LLM checkpoint caches")
	apiURL := flag.String("api-url", "https://aibalance.yaklang.com/v1/chat/completions", "OpenAI-compatible chat completions endpoint")
	apiKeyFlag := flag.String("api-key", "", "LLM API key (falls back to SECVEC_LLM_API_KEY env var; never hardcode keys)")
	model := flag.String("model", "deepseek-flash-cyber", "LLM auditor model ID (e.g. deepseek-flash-cyber, deepseek-v3, gpt-4.1, claude-sonnet-4)")
	verifyURL := flag.String("verify-api-url", "", "Optional 2nd blind-judge chat completions endpoint for zero-primitive evasion consensus (defaults to -api-url)")
	verifyKeyFlag := flag.String("verify-api-key", "", "Optional 2nd blind-judge API key (falls back to SECVEC_VERIFY_LLM_API_KEY or -api-key)")
	verifyModel := flag.String("verify-model", "", "Optional 2nd blind-judge model ID (e.g. qwen-max, claude-sonnet-4) for >=0.95 dual-consensus zero-prim bypass")
	offline := flag.Bool("offline", false, "Replay cached LLM verdicts & deterministic deep miners without making remote API calls")
	deepMine := flag.Bool("deep-mine", true, "Include minimal-edit confusion triplets, 5-view transport variants, Next.js RSC/Ops-DSL hard negatives & parser-differential miners")
	inputJSONL := flag.String("input-jsonl", "", "Comma-separated path(s) to custom external raw JSONL files (L7 payloads, shadow telemetry, or bilateral HTTP flows)")
	customOnly := flag.Bool("custom-only", false, "Clean only -input-jsonl custom corpora without harvesting public web benchmarks")
	minConf := flag.Float64("min-conf", 0.92, "Minimum LLM confidence threshold [0.50..1.00] required for sample admission")
	requireCWEMatch := flag.Bool("require-cwe-match", true, "Enforce strict Class <-> canonical CWE-xxx + MITRE ATT&CK Txxxx/TAxxxx cross-validation")
	coresetDedup := flag.Bool("coreset-dedup", false, "Enable Margin-Aware Coreset Dedup (strong 0.975 interior compression + 0.999 gray-zone boundary retention)")
	coresetInnerCos := flag.Float64("coreset-inner-cos", 0.975, "Cosine similarity dedup ceiling inside high-confidence safe/attack clusters when -coreset-dedup is enabled")
	coresetBoundaryCos := flag.Float64("coreset-boundary-cos", 0.999, "Cosine similarity dedup ceiling inside decision-boundary gray zone (AttackProb in [0.12,0.88]) when -coreset-dedup is enabled")
	batchSize := flag.Int("batch-size", 20, "Items per LLM batch request")
	workers := flag.Int("workers", 16, "Concurrent LLM worker goroutines")
	maxLLMPayloads := flag.Int("max-llm-payloads", 22000, "Max deduplicated ambiguous/external L7 payloads sent to LLM per run")
	maxLLMFlows := flag.Int("max-llm-flows", 2600, "Max deduplicated bilateral HTTP flows sent to LLM per run")
	evalModelPath := flag.String("eval-model", "", "Optional payload .svmodel path for -mode=mine (default: embedded model)")
	flag.Parse()

	opts := CleanOptions{
		InputJSONL:         *inputJSONL,
		CustomOnly:         *customOnly || (*mode == "ingest" && *inputJSONL != ""),
		Offline:            *offline,
		IncludeDeepMining:  *deepMine || *mode == "mine-deep",
		VerifyModel:        *verifyModel,
		MinConfidence:      *minConf,
		RequireCWEMatch:    *requireCWEMatch,
		CoresetDedup:       *coresetDedup,
		CoresetInnerCos:    *coresetInnerCos,
		CoresetBoundaryCos: *coresetBoundaryCos,
	}
	if opts.MinConfidence <= 0 || opts.MinConfidence > 1.0 {
		opts.MinConfidence = 0.92
	}

	if *mode == "audit-train" {
		if err := AuditWildTrainOnly(*repoRoot, *evalModelPath); err != nil {
			panic(err)
		}
		return
	}

	if err := os.MkdirAll(*cacheDir, 0755); err != nil {
		panic(err)
	}

	if *mode == "gen-wire" {
		if _, err := GenerateCleanWireTelemetryCorpus(*repoRoot, *cacheDir); err != nil {
			panic(err)
		}
		return
	}

	apiKey := *apiKeyFlag
	if apiKey == "" {
		apiKey = os.Getenv("SECVEC_LLM_API_KEY")
	}
	needRemoteKey := !*offline && *mode != "mine-deep" && *mode != "mine-shadow"
	if apiKey == "" && needRemoteKey {
		fmt.Fprintln(os.Stderr, "ERROR: missing LLM API key; pass -api-key / SECVEC_LLM_API_KEY, or pass -offline to replay cached verdicts & deterministic miners")
		os.Exit(1)
	}

	t0 := time.Now()
	fmt.Println("=== Building Zero-Leakage Holdout Quarantine & Base Train Vector Index ===")
	q, err := BuildQuarantineIndex(*repoRoot)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Quarantine locked: %d holdout keys, %d holdout 128d vectors (%d L7 units, %d Flow units), %d base train vectors, %d benign anchors\n",
		len(q.holdoutKeys), len(q.holdoutVecs), len(q.holdoutUnits88), len(q.holdoutUnits128), len(q.existingTrainVecs), len(q.benignAnchorUnits88))

	llm, err := NewLLMClient(
		*apiURL,
		apiKey,
		*model,
		filepath.Join(*cacheDir, "llm_payload_cache.jsonl"),
		filepath.Join(*cacheDir, "llm_flow_cache.jsonl"),
	)
	if err != nil {
		panic(err)
	}
	llm.requireCWECache = opts.RequireCWEMatch
	llm.offline = opts.Offline || apiKey == ""

	if *verifyModel != "" {
		vURL := *verifyURL
		if vURL == "" {
			vURL = *apiURL
		}
		vKey := *verifyKeyFlag
		if vKey == "" {
			vKey = os.Getenv("SECVEC_VERIFY_LLM_API_KEY")
		}
		if vKey == "" {
			vKey = apiKey
		}
		vClient, vErr := NewLLMClient(
			vURL,
			vKey,
			*verifyModel,
			filepath.Join(*cacheDir, "llm_verify_payload_cache.jsonl"),
			"",
		)
		if vErr != nil {
			panic(vErr)
		}
		vClient.requireCWECache = true
		vClient.offline = opts.Offline || vKey == ""
		opts.verifyLLM = vClient
	}

	if *mode == "mine-shadow" {
		if err := ExecuteShadowMiningCLI(*inputJSONL, *cacheDir, *evalModelPath, q); err != nil {
			panic(err)
		}
		return
	}

	if *mode == "mine-deep" {
		opts.Offline = true
		opts.CoresetDedup = true
		if opts.CoresetBoundaryCos < 0.9995 {
			opts.CoresetBoundaryCos = 0.9995
		}
		llm.offline = true
		if _, _, err := ExecutePlanA(*repoRoot, *cacheDir, q, llm, *maxLLMPayloads, *batchSize, *workers, opts); err != nil {
			panic(err)
		}
		if _, err := GenerateDeepBilateralFlows(*cacheDir, q); err != nil {
			panic(err)
		}
		if _, err := GenerateCleanWireTelemetryCorpus(*repoRoot, *cacheDir); err != nil {
			panic(err)
		}
		return
	}

	report := FullCleaningReport{
		Timestamp: time.Now().Format(time.RFC3339),
		Model:     *model,
		Options:   opts,
	}

	if *mode == "mine" {
		fmt.Println("\n=== Executing Stage 1: Training-Only 128d Blind-Spot & FP Root-Cause Mining ===")
		if _, err := ExecuteMining(*repoRoot, *cacheDir, *evalModelPath, q, llm); err != nil {
			panic(err)
		}
		return
	}

	var rawHFRows []cachedHFRow
	if *mode == "all" || *mode == "plan-a" || *mode == "ingest" {
		fmt.Printf("\n=== Executing Plan A: L7 29-Class Payload Harvesting, Dedup (coreset=%v) & %s Audit (minConf=%.2f, cweMatch=%v) ===\n",
			opts.CoresetDedup, *model, opts.MinConfidence, opts.RequireCWEMatch)
		stA, hfRows, err := ExecutePlanA(*repoRoot, *cacheDir, q, llm, *maxLLMPayloads, *batchSize, *workers, opts)
		if err != nil {
			panic(err)
		}
		rawHFRows = hfRows
		report.PlanAPayloads = stA
	}

	if *mode == "all" || *mode == "plan-b" || (*mode == "ingest" && hasCustomFlowRecords(*inputJSONL)) {
		if len(rawHFRows) == 0 && !opts.CustomOnly {
			_, rawHFRows = harvestHuggingFacePayloads(*cacheDir)
		}
		fmt.Printf("\n=== Executing Plan B: Bilateral HTTP Flow Corpus Expansion & %s Audit (minConf=%.2f) ===\n",
			*model, opts.MinConfidence)
		stB, err := ExecutePlanB(*repoRoot, *cacheDir, q, llm, rawHFRows, *maxLLMFlows, *batchSize, *workers, opts)
		if err != nil {
			panic(err)
		}
		report.PlanBFlows = stB
	}

	report.APICalls = llm.apiCalls.Load()
	report.TotalTokens = llm.totalTokens.Load()
	report.CachedTokens = llm.cachedTokens.Load()
	report.ElapsedSec = time.Since(t0).Seconds()

	repBytes, _ := json.MarshalIndent(report, "", "  ")
	repPath := filepath.Join(*cacheDir, "cleaning_report.json")
	_ = os.WriteFile(repPath, repBytes, 0644)
	fmt.Printf("\n=== Cleaning Complete in %.1fs (API calls=%d, tokens=%d, cached_tokens=%d) ===\nReport saved to %s\n",
		report.ElapsedSec, report.APICalls, report.TotalTokens, report.CachedTokens, repPath)
}
