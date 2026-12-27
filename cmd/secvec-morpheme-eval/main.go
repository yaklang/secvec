//go:build minirehs_regions

// Command secvec-morpheme-eval runs reproducible offline ablation (B0..B6),
// composite reducer route comparisons (Routes A, B, C, Hybrid BC), 12-axis
// structural generalization tests, feature information-gain/redundancy/learning
// evaluations, and single/multi-worker latency & scaling benchmarks.
//
// Governance invariants:
//   - Zero network access; zero command/payload execution.
//   - B6 and representation learners train STRICTLY on BuildAuthorizedMorphemeTrainingSamples()
//     (SecVec's built-in template-isolated trainSet). Evaluation datasets with
//     training_eligible=false are NEVER used to fit weights or tune thresholds.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/offline"
)

type evalRecord struct {
	ID             string
	GroupID        string
	Track          string
	Category       string
	Mode           string // payload, query, form, json, http
	FramedRaw      []byte
	Expected       string // malicious, benign, boundary
	ExpectedFamily string
	IsTechDocOrLog bool // Section 14.5: technical docs/CLI/logs tracked separately from ordinary business benign
}

type tierMetrics struct {
	OtherN                   int     `json:"other_n"`
	ShadowAttackN            int     `json:"shadow_attack_n"`
	ShadowBusinessN          int     `json:"shadow_business_n"`
	ShadowAttackBlocks       int     `json:"shadow_attack_blocks"`
	ShadowBusinessBlocks     int     `json:"shadow_business_blocks"`
	FiveModeGroups           int     `json:"five_mode_groups"`
	FiveModeAttackGroups     int     `json:"five_mode_attack_groups"`
	FiveModeAttackAllHit     int     `json:"five_mode_attack_all_hit"`
	FiveModeAttackAllMiss    int     `json:"five_mode_attack_all_miss"`
	FiveModeAttackMixed      int     `json:"five_mode_attack_mixed"`
	Tier                     string  `json:"tier"`
	TotalRecords             int     `json:"total_records"`
	EffectiveDenominator     int     `json:"effective_denominator"`
	MaliciousN               int     `json:"malicious_n"`
	BenignTotalN             int     `json:"benign_total_n"`
	BenignBusinessN          int     `json:"benign_business_n"`
	BenignTechDocN           int     `json:"benign_techdoc_n"`
	BoundaryN                int     `json:"boundary_n"`
	SecuritySignalMalRate    float64 `json:"security_signal_mal_rate"`
	SecuritySignalBenRate    float64 `json:"security_signal_ben_rate"`
	ModelAttackMalRate       float64 `json:"model_attack_mal_rate"`
	ModelAttackBenRate       float64 `json:"model_attack_ben_rate"`
	TP                       int     `json:"tp"`
	FN                       int     `json:"fn"`
	FPAll                    int     `json:"fp_all"`
	FPBusiness               int     `json:"fp_business"`
	FPTechDoc                int     `json:"fp_techdoc"`
	TNAll                    int     `json:"tn_all"`
	Recall                   float64 `json:"recall"`
	Precision                float64 `json:"precision"`
	FPRAll                   float64 `json:"fpr_all"`
	FPRBusiness              float64 `json:"fpr_business"`
	FPRTechDoc               float64 `json:"fpr_techdoc"`
	FNR                      float64 `json:"fnr"`
	F1                       float64 `json:"f1"`
	ReviewMalRate            float64 `json:"review_mal_rate"`
	ReviewBenRate            float64 `json:"review_ben_rate"`
	BoundaryAlertRate        float64 `json:"boundary_alert_rate"`
	BoundaryReviewRate       float64 `json:"boundary_review_rate"`
	IncompleteRate           float64 `json:"incomplete_rate"`
	AttributionCoverage      float64 `json:"attribution_coverage"`
	FamilyAccuracy           float64 `json:"family_accuracy"`
	EvidenceCoverage         float64 `json:"evidence_coverage"`
	ShadowWouldBlockMalRate  float64 `json:"shadow_would_block_mal_rate"`
	ShadowWouldBlockBenFPR   float64 `json:"shadow_would_block_ben_fpr"`
	SimulatedBlockMalRate    float64 `json:"simulated_block_mal_rate"`
	SimulatedBlockBenFPR     float64 `json:"simulated_block_ben_fpr"`
	GainedHitsVsB0           int     `json:"gained_hits_vs_b0"`
	LostHitsVsB0             int     `json:"lost_hits_vs_b0"`
	NewFPVsB0                int     `json:"new_fp_vs_b0"`
	EliminatedFPVsB0         int     `json:"eliminated_fp_vs_b0"`
	CrossModeConsistentRatio float64 `json:"cross_mode_consistent_ratio,omitempty"`
}

type datasetReport struct {
	Name           string               `json:"name"`
	GovernanceNote string               `json:"governance_note"`
	Tiers          []tierMetrics        `json:"tiers"`
	TrackBreakdown map[string][]float64 `json:"track_recall_b0_vs_b6,omitempty"`
	FailureSamples []failureCaseSummary `json:"sample_failures_b6,omitempty"`
}

type failureCaseSummary struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // FN or FP_business
	Mode     string `json:"mode"`
	Track    string `json:"track"`
	Category string `json:"category"`
	Family   string `json:"family"`
	Basis    string `json:"basis"`
	Length   int    `json:"length"`
}

type routeBenchResult struct {
	Route          string  `json:"route"`
	HoldoutF1      float64 `json:"holdout_f1"`
	Wave2Recall    float64 `json:"wave2_recall"`
	Wave2BusFPR    float64 `json:"wave2_business_fpr"`
	NestedPassRate float64 `json:"nested_expr_pass_rate"`
	ThroughputMBps float64 `json:"throughput_mb_s"`
	NsPerByte      float64 `json:"ns_per_byte"`
	AllocsPerOp    int     `json:"allocs_per_op"`
}

type genAxisResult struct {
	Axis          string   `json:"axis"`
	Cases         int      `json:"cases"`
	B0Score       *float64 `json:"b0_score,omitempty"` // kernel-only checks have no detector baseline
	B5Score       float64  `json:"b5_score"`
	B6Score       float64  `json:"b6_score"`
	MeanCosineSim float64  `json:"mean_cosine_sim,omitempty"`
	Note          string   `json:"note"`
}

type layerInfoStats struct {
	LayerName        string  `json:"layer_name"`
	Dims             string  `json:"dims"`
	MeanMI_Bits      float64 `json:"mean_mi_bits"`
	MaxMI_Bits       float64 `json:"max_mi_bits"`
	TopFeature       string  `json:"top_feature"`
	MeanIntraCorrAbs float64 `json:"mean_intra_abs_corr"`
}

type repModelEval struct {
	RepName       string  `json:"rep_name"`
	Dim           int     `json:"dim"`
	HoldoutRecall float64 `json:"holdout_recall"`
	HoldoutFPR    float64 `json:"holdout_fpr"`
	HoldoutF1     float64 `json:"holdout_f1"`
	OODRecall     float64 `json:"ood_unseen_template_recall"`
	OODFPR        float64 `json:"ood_benign_fpr"`
	ECE           float64 `json:"expected_calibration_error"`
	InferNsPerOp  float64 `json:"infer_ns_per_op"`
}

type distanceStudy struct {
	Space                        string  `json:"space"`
	IsomorphicDiffLiteralCos     float64 `json:"isomorphic_diff_literal_cosine_dist"`
	NonIsomorphicSameWordCos     float64 `json:"non_isomorphic_same_word_cosine_dist"`
	SeparationRatioNonIsoOverIso float64 `json:"separation_ratio_noniso_over_iso"`
}

type perfReport struct {
	Backend               string         `json:"backend"`
	WorkspaceFixedBytes   uintptr        `json:"workspace_fixed_bytes"`
	AllocsPerScan         int            `json:"allocs_per_scan"`
	BytesAllocatedPerScan int            `json:"bytes_allocated_per_scan"`
	NsPerByte_1KB         float64        `json:"ns_per_byte_1kb"`
	NsPerToken_1KB        float64        `json:"ns_per_token_1kb"`
	NsPerComposite_1KB    float64        `json:"ns_per_composite_1kb"`
	ScalingCurve          []scalingPoint `json:"scaling_curve"`
	LatencyPayload_P50_Us float64        `json:"latency_payload_p50_us"`
	LatencyPayload_P95_Us float64        `json:"latency_payload_p95_us"`
	LatencyPayload_P99_Us float64        `json:"latency_payload_p99_us"`
	LatencyPayload_P999Us float64        `json:"latency_payload_p999_us"`
	SingleWorkerMBps      float64        `json:"single_worker_mb_s"`
	SingleWorkerMbps      float64        `json:"single_worker_mbps"`
	SingleWorkerQPS       float64        `json:"single_worker_qps"`
	MultiWorkerCount      int            `json:"multi_worker_count"`
	MultiWorkerMBps       float64        `json:"multi_worker_mb_s"`
	MultiWorkerMbps       float64        `json:"multi_worker_mbps"`
	MultiWorkerQPS        float64        `json:"multi_worker_qps"`
	EndToEndOverheadPct   float64        `json:"b5_vs_b0_payload_latency_delta_pct"`
}

type scalingPoint struct {
	SizeBytes     int     `json:"size_bytes"`
	TotalNs       float64 `json:"total_ns"`
	NsPerByte     float64 `json:"ns_per_byte"`
	ThroughputMBs float64 `json:"throughput_mb_s"`
	PeakDepth     uint8   `json:"peak_stack_depth"`
}

type fullExperimentOutput struct {
	GeneratedAt      string             `json:"generated_at"`
	GoVersion        string             `json:"go_version"`
	Arch             string             `json:"arch"`
	Backend          string             `json:"backend"`
	TrainGovernance  map[string]any     `json:"train_governance"`
	AblationDatasets []datasetReport    `json:"ablation_datasets"`
	RouteComparison  []routeBenchResult `json:"route_comparison"`
	Generalization12 []genAxisResult    `json:"generalization_12_axes"`
	LayerInformation []layerInfoStats   `json:"layer_information"`
	RepComparison    []repModelEval     `json:"representation_learning"`
	DistanceStudy    []distanceStudy    `json:"vector_distance_study"`
	Performance      perfReport         `json:"performance"`
}

func detectBackendName() string {
	// Check CGO availability via runtime/build context heuristic
	return fmt.Sprintf("%s/%s (cpus=%d)", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
}

func main() {
	var (
		corpusDir string
		outDir    string
		backend   string
	)
	var full bool
	flag.BoolVar(&full, "full", false, "require all replay panels and evaluate every original record")
	flag.StringVar(&corpusDir, "corpus-dir", "", "optional path to secvec-corpus root for offline datasets")
	flag.StringVar(&outDir, "out-dir", ".", "directory to write JSON experimental results")
	flag.StringVar(&backend, "backend", "default", "label for backend (cgo or purego)")
	flag.Parse()

	startAll := time.Now()
	fmt.Printf("[secvec-morpheme-eval] Starting experimental suite (%s, backend=%s)...\n", detectBackendName(), backend)

	// 1. Authorized training ONLY on BuildAuthorizedMorphemeTrainingSamples() train split!
	trainSet, holdoutSet := secvec.BuildAuthorizedMorphemeTrainingSamples()
	b6Model, err := secvec.TrainMorphemeSidecarModel(
		trainSet,
		secvec.RepFusedCore,
		"secvec.BuildPayloadBenchmarkDataset().trainSet ONLY (template-isolated, 0 evaluation_only data)",
	)
	if err != nil {
		fatalf("train B6 model: %v", err)
	}

	eng, err := secvec.NewExperimentalMorphemeEngine(b6Model)
	if err != nil {
		fatalf("init engine: %v", err)
	}

	report := fullExperimentOutput{
		GeneratedAt: time.Now().Format(time.RFC3339),
		GoVersion:   runtime.Version(),
		Arch:        detectBackendName(),
		Backend:     backend,
		TrainGovernance: map[string]any{
			"b6_train_source":               "secvec.BuildPayloadBenchmarkDataset().trainSet",
			"b6_representation":             secvec.RepFusedCore.Name(),
			"b6_train_samples":              len(trainSet),
			"b6_holdout_samples":            len(holdoutSet),
			"evaluation_only_used_in_train": 0,
			"threshold_tuned_on_eval":       false,
		},
	}

	// ---- Suite 1: B0..B6 Progressive Ablation ----
	holdoutRecs := convertAuthorizedToEvalRecords(holdoutSet)
	fmt.Printf("[Suite 1] Evaluating D1 Authorized Holdout (%d records)...\n", len(holdoutRecs))
	report.AblationDatasets = append(report.AblationDatasets, evaluateDatasetB0ToB6(
		eng, "D1_SecVec_TemplateIsolated_Holdout",
		"Template-isolated holdoutSet from corpus.go (0 group overlap with trainSet)",
		holdoutRecs, nil,
	))

	var wave2Recs []evalRecord
	if full && corpusDir == "" {
		fatalf("-full needs -corpus-dir")
	}
	if corpusDir != "" {
		missing := func(name string, err error) bool {
			if err == nil {
				return false
			}
			if !full && os.IsNotExist(err) {
				fmt.Printf("[Suite 1] Missing optional panel %s\n", name)
				return true
			}
			fatalf("%s: %v", name, err)
			return true
		}
		for _, p := range []struct{ file, name, mode string }{
			{"wild", "D2a_Legacy_Wild_Payload", "payload"},
			{"hard", "D2b_Legacy_HardNeg_Payload", "payload"},
			{"06_classical_twins_payload", "D2c_EvalDev_Classical_Twins_Payload", "payload"},
			{"wcp", "D2d_Legacy_WCP_20k_HTTP", "http"},
			{"06_classical_twins_http", "D2e_EvalDev_Classical_Twins_HTTP", "http"},
		} {
			recs, err := loadZstFrameRecords(filepath.Join(corpusDir, "evaluation/frames", p.file+".bin.zst"), p.mode, false)
			if missing(p.file, err) {
				continue
			}
			if len(recs) == 0 {
				fatalf("empty frame %s", p.file)
			}
			fmt.Printf("[Suite 1] Evaluating %s (%d records)...\n", p.name, len(recs))
			report.AblationDatasets = append(report.AblationDatasets, evaluateDatasetB0ToB6(eng, p.name, "Evaluation replay only. The original framed bytes and labels are retained.", recs, nil))
		}
		for _, p := range []struct{ dir, name string }{
			{"pi-adversarial-boundary-w2-20261223", "D3_PI_Wave2_Multilingual_Widechar_Control"},
			{"pi-adversarial-boundary-20261223", "D4_PI_Wave1_MultiVuln_Boundary"},
			{"waf-adversarial-v040-20261222", "D5_WAF_Adversarial_v040"},
			{"waf-cmdi-stress-20261222", "D6_CMDi_Stress"},
		} {
			stride := 1
			if !full && strings.HasPrefix(p.name, "D5_") {
				stride = 12
			}
			recs, groups, err := loadReplayPanel(filepath.Join(corpusDir, "evaluation", p.dir), stride)
			if missing(p.name, err) {
				continue
			}
			if strings.HasPrefix(p.name, "D3_") {
				wave2Recs = recs
			}
			note := fmt.Sprintf("Evaluation only. Original bytes, stride %d. Only explicit benign tiers are separated. Five-mode agreement requires all five fields.", stride)
			fmt.Printf("[Suite 1] Evaluating %s (%d records)...\n", p.name, len(recs))
			report.AblationDatasets = append(report.AblationDatasets, evaluateDatasetB0ToB6(eng, p.name, note, recs, groups))
		}
	}

	// ---- Suite 2: Composite Reduction Route Comparison (A vs B vs C vs Hybrid BC) ----
	fmt.Println("[Suite 2] Comparing Composite Reduction Routes (A, B, C, Hybrid BC)...")
	report.RouteComparison = runRouteComparison(eng, holdoutRecs, wave2Recs)

	// ---- Suite 3: 12-Axis Structural Generalization & Invariance Suite ----
	fmt.Println("[Suite 3] Running 12-Axis Generalization, Chunking, Dilution, and Overflow Suite...")
	report.Generalization12 = run12GeneralizationSuite(eng)

	// ---- Suite 4: Feature Information Gain, Redundancy, Distance & Representation Learning ----
	fmt.Println("[Suite 4] Computing Mutual Information, Redundancy, Cosine Distances & 10-Rep Models...")
	infoPool := holdoutRecs
	if len(wave2Recs) > 0 {
		infoPool = append(append([]evalRecord(nil), holdoutRecs...), wave2Recs...)
	}
	report.LayerInformation = computeLayerInformationAndRedundancy(infoPool)
	report.DistanceStudy = runVectorDistanceStudy()
	report.RepComparison = runRepresentationLearningStudy(trainSet, holdoutSet)

	// ---- Suite 5: Performance, Latency Percentiles, Memory Ledger & Scaling ----
	fmt.Println("[Suite 5] Measuring Performance, P50..P99.9 Latency, Scaling Linearity, and Multi-Worker QPS...")
	report.Performance = runPerformanceSuite(eng, backend)

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fatalf("mkdir out-dir: %v", err)
	}
	outFile := filepath.Join(outDir, fmt.Sprintf("experiment_results_%s.json", backend))
	rawJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fatalf("marshal json: %v", err)
	}
	if err := os.WriteFile(outFile, rawJSON, 0o644); err != nil {
		fatalf("write %s: %v", outFile, err)
	}
	fmt.Printf("[secvec-morpheme-eval] Completed in %.2fs -> %s\n", time.Since(startAll).Seconds(), outFile)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	os.Exit(1)
}

func convertAuthorizedToEvalRecords(samples []secvec.AuthorizedMorphemeSample) []evalRecord {
	out := make([]evalRecord, 0, len(samples))
	for i, s := range samples {
		exp := "benign"
		if s.IsAttack {
			exp = "malicious"
		}
		isTech := !s.IsAttack && s.IsHardNegative && (strings.Contains(strings.ToLower(s.Label), "code") ||
			strings.Contains(strings.ToLower(s.Label), "doc") || strings.Contains(strings.ToLower(s.Label), "log") ||
			strings.Contains(strings.ToLower(s.GroupKey), "doc") || strings.Contains(strings.ToLower(s.GroupKey), "tech"))
		out = append(out, evalRecord{
			ID:             fmt.Sprintf("holdout-%04d", i),
			GroupID:        s.GroupKey,
			Track:          s.Label,
			Category:       s.GroupKey,
			Mode:           "payload",
			FramedRaw:      s.Payload,
			Expected:       exp,
			ExpectedFamily: s.Label,
			IsTechDocOrLog: isTech,
		})
	}
	return out
}

func loadZstFrameRecords(path, mode string, techDoc bool) ([]evalRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec, err := zstd.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	var recs []evalRecord
	for {
		fr, err := offline.ReadFrame(dec, 4<<20, nil)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		exp := "benign"
		if fr.Label == 1 {
			exp = "malicious"
		}
		recs = append(recs, evalRecord{
			ID:             fmt.Sprintf("%s-%d", filepath.Base(path), fr.ID),
			Mode:           mode,
			FramedRaw:      fr.Raw,
			Expected:       exp,
			IsTechDocOrLog: techDoc,
		})
	}
	return recs, nil
}

type replayRow struct {
	ID              string `json:"sample_id"`
	Mode            string
	Raw             string `json:"raw_b64"`
	Digest          string `json:"raw_sha256"`
	Expected        string
	Slice           string
	Family          string `json:"expected_family"`
	Tier            string `json:"benign_tier"`
	Track, Category string
}

type crossModeGroup struct {
	Members map[string]string
}

func readRows[T any](path string, consume func(T, int) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	n := 0
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		n++
		var row T
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return fmt.Errorf("%s row %d: %w", path, n, err)
		}
		if err := consume(row, n); err != nil {
			return fmt.Errorf("%s row %d: %w", path, n, err)
		}
	}
	return sc.Err()
}

// Do not reframe an evaluation input, guess its class from prose, or drop
// a malformed row. Keep policy and out-of-family rows outside the binary
// denominator but inside the replay and report their count.
func loadReplayPanel(dir string, stride int) ([]evalRecord, []crossModeGroup, error) {
	if stride < 1 {
		return nil, nil, fmt.Errorf("invalid replay stride %d", stride)
	}
	var recs []evalRecord
	seen := make(map[string]bool)
	err := readRows(filepath.Join(dir, "records.jsonl"), func(r replayRow, n int) error {
		raw, err := base64.StdEncoding.DecodeString(r.Raw)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != r.Digest {
			return fmt.Errorf("invalid original bytes or digest")
		}
		if r.ID == "" || seen[r.ID] {
			return fmt.Errorf("missing or duplicate id")
		}
		seen[r.ID] = true
		if (n-1)%stride != 0 {
			return nil
		}
		expected := r.Slice
		if expected == "" {
			expected = r.Expected
		}
		if expected == "malicious_cmdi" {
			expected = "malicious"
		}
		if r.Track == "" {
			r.Track = r.Category
		}
		tech := r.Tier == "hard_benign_cli_or_doc" || r.Tier == "hard_benign_log_or_path"
		recs = append(recs, evalRecord{ID: r.ID, Mode: r.Mode, Track: r.Track, Category: r.Category, FramedRaw: raw,
			Expected: expected, ExpectedFamily: r.Family, IsTechDocOrLog: tech})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(recs) == 0 {
		return nil, nil, fmt.Errorf("empty evaluation panel")
	}
	var groups []crossModeGroup
	err = readRows(filepath.Join(dir, "cross_mode_groups.jsonl"), func(g crossModeGroup, _ int) error {
		for _, id := range g.Members {
			if !seen[id] {
				return fmt.Errorf("unknown group member")
			}
		}
		groups = append(groups, g)
		return nil
	})
	return recs, groups, err
}

// evaluateDatasetB0ToB6 evaluates all 7 tiers (B0..B6) across all records in parallel workers.
func evaluateDatasetB0ToB6(
	eng *secvec.ExperimentalMorphemeEngine,
	name, govNote string,
	recs []evalRecord,
	groups []crossModeGroup,
) datasetReport {
	n := len(recs)
	tiers := []secvec.AblationTier{
		secvec.AblationB0Baseline,
		secvec.AblationB1LexicalAtoms,
		secvec.AblationB2BoundaryEvidence,
		secvec.AblationB3CompositeAtoms,
		secvec.AblationB4PartialASTRelation,
		secvec.AblationB5SemanticVector,
		secvec.AblationB6LearnedModel,
	}

	outcomes := make([][7]secvec.MorphemeDecisionOutcome, n)
	numWorkers := min(runtime.NumCPU(), 16)
	var cursor atomic.Int64
	var wg sync.WaitGroup

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mws := morpheme.NewWorkspace()
			var hws secvec.HTTPRegionWorkspace
			defer hws.Close()

			for {
				i := int(cursor.Add(1) - 1)
				if i >= n {
					break
				}
				rec := &recs[i]
				for tIdx, tier := range tiers {
					out, err := eng.EvaluateInto(rec.Mode, rec.FramedRaw, tier, morpheme.RouteHybridBC, mws, &hws)
					if err != nil {
						fatalf("replay %s record %d tier %d: %v", rec.Mode, i, tier, err)
					}
					outcomes[i][tIdx] = out
				}
			}
		}()
	}
	wg.Wait()

	// Build ID -> index lookup for cross-mode consistency
	idToIdx := make(map[string]int, n)
	for i := range recs {
		if recs[i].ID != "" {
			idToIdx[recs[i].ID] = i
		}
	}

	rep := datasetReport{
		Name:           name,
		GovernanceNote: govNote,
		Tiers:          make([]tierMetrics, 7),
	}

	trackCounts := make(map[string][3]int) // [malTotal, b0Hits, b6Hits]

	for tIdx, tier := range tiers {
		var m tierMetrics
		m.Tier = tier.String()
		m.TotalRecords = n

		var sigMal, sigBen, modMal, modBen int
		var revMal, revBen, bndAlert, bndRev, incomp int
		var attrAlertN, famCorrectN, famEvalN, evidAlertN, alertTotal int
		var shMal, shBen, simMal, simBen int

		for i := range recs {
			rec := &recs[i]
			o := &outcomes[i][tIdx]
			b0 := &outcomes[i][0]

			if o.Incomplete {
				incomp++
			}
			if o.DetectorAlert {
				alertTotal++
				if o.Family != "" {
					attrAlertN++
				}
				if o.HasProvenSpan {
					evidAlertN++
				}
			}

			switch rec.Expected {
			case "malicious":
				m.MaliciousN++
				if rec.Mode != "payload" {
					m.ShadowAttackN++
				}
				if o.HasSecuritySignal {
					sigMal++
				}
				if o.ModelAttack {
					modMal++
				}
				if o.Review {
					revMal++
				}
				if o.ShadowWouldBlock {
					shMal++
				}
				if o.SimulatedWAFBlock {
					simMal++
				}
				if o.DetectorAlert {
					m.TP++
					if !b0.DetectorAlert {
						m.GainedHitsVsB0++
					}
					if rec.ExpectedFamily != "" && rec.ExpectedFamily != "Benign" {
						famEvalN++
						if familiesMatch(o.Family, rec.ExpectedFamily) {
							famCorrectN++
						}
					}
				} else {
					m.FN++
					if b0.DetectorAlert {
						m.LostHitsVsB0++
					}
					if tIdx == 6 && len(rep.FailureSamples) < 12 {
						rep.FailureSamples = append(rep.FailureSamples, failureCaseSummary{
							ID: rec.ID, Kind: "FN", Mode: rec.Mode, Track: rec.Track,
							Category: rec.Category, Family: rec.ExpectedFamily, Basis: o.Basis, Length: len(rec.FramedRaw),
						})
					}
				}
				if tIdx == 0 || tIdx == 6 {
					tc := trackCounts[rec.Track]
					if tIdx == 0 {
						tc[0]++
						if o.DetectorAlert {
							tc[1]++
						}
					} else if o.DetectorAlert {
						tc[2]++
					}
					trackCounts[rec.Track] = tc
				}

			case "benign":
				m.BenignTotalN++
				if rec.IsTechDocOrLog {
					m.BenignTechDocN++
				} else {
					m.BenignBusinessN++
					if rec.Mode != "payload" {
						m.ShadowBusinessN++
					}
				}
				if o.HasSecuritySignal {
					sigBen++
				}
				if o.ModelAttack {
					modBen++
				}
				if o.Review {
					revBen++
				}
				if o.ShadowWouldBlock && !rec.IsTechDocOrLog {
					shBen++
				}
				if o.SimulatedWAFBlock && !rec.IsTechDocOrLog {
					simBen++
				}
				if o.DetectorAlert {
					m.FPAll++
					if rec.IsTechDocOrLog {
						m.FPTechDoc++
					} else {
						m.FPBusiness++
						if tIdx == 6 && len(rep.FailureSamples) < 18 {
							rep.FailureSamples = append(rep.FailureSamples, failureCaseSummary{
								ID: rec.ID, Kind: "FP_business", Mode: rec.Mode, Track: rec.Track,
								Category: rec.Category, Family: o.Family, Basis: o.Basis, Length: len(rec.FramedRaw),
							})
						}
					}
					if !b0.DetectorAlert {
						m.NewFPVsB0++
					}
				} else {
					m.TNAll++
					if b0.DetectorAlert {
						m.EliminatedFPVsB0++
					}
				}

			case "boundary":
				m.BoundaryN++
				if o.DetectorAlert {
					bndAlert++
				}
				if o.Review {
					bndRev++
				}
			}
		}

		m.OtherN = n - m.MaliciousN - m.BenignTotalN - m.BoundaryN
		m.EffectiveDenominator = m.MaliciousN + m.BenignTotalN
		m.SecuritySignalMalRate = safeRate(sigMal, m.MaliciousN)
		m.SecuritySignalBenRate = safeRate(sigBen, m.BenignTotalN)
		m.ModelAttackMalRate = safeRate(modMal, m.MaliciousN)
		m.ModelAttackBenRate = safeRate(modBen, m.BenignTotalN)
		m.Recall = safeRate(m.TP, m.MaliciousN)
		m.FNR = safeRate(m.FN, m.MaliciousN)
		m.Precision = safeRate(m.TP, m.TP+m.FPAll)
		m.FPRAll = safeRate(m.FPAll, m.BenignTotalN)
		m.FPRBusiness = safeRate(m.FPBusiness, m.BenignBusinessN)
		m.FPRTechDoc = safeRate(m.FPTechDoc, m.BenignTechDocN)
		if m.Recall+m.Precision > 0 {
			m.F1 = 2 * m.Recall * m.Precision / (m.Recall + m.Precision)
		}
		m.ReviewMalRate = safeRate(revMal, m.MaliciousN)
		m.ReviewBenRate = safeRate(revBen, m.BenignTotalN)
		m.BoundaryAlertRate = safeRate(bndAlert, m.BoundaryN)
		m.BoundaryReviewRate = safeRate(bndRev, m.BoundaryN)
		m.IncompleteRate = safeRate(incomp, n)
		m.AttributionCoverage = safeRate(attrAlertN, alertTotal)
		m.FamilyAccuracy = safeRate(famCorrectN, famEvalN)
		m.EvidenceCoverage = safeRate(evidAlertN, alertTotal)
		m.ShadowAttackBlocks, m.ShadowBusinessBlocks = shMal, shBen
		m.ShadowWouldBlockMalRate = safeRate(shMal, m.ShadowAttackN)
		m.ShadowWouldBlockBenFPR = safeRate(shBen, m.ShadowBusinessN)
		m.SimulatedBlockMalRate = safeRate(simMal, m.MaliciousN)
		m.SimulatedBlockBenFPR = safeRate(simBen, m.BenignBusinessN)

		consistent := 0
		for _, g := range groups {
			if len(g.Members) != 5 {
				continue
			}
			seen, alerts, attack := 0, 0, true
			for _, mode := range []string{"payload", "query", "form", "json", "http"} {
				idx, ok := idToIdx[g.Members[mode]]
				if !ok || recs[idx].Mode != mode {
					break
				}
				seen++
				if outcomes[idx][tIdx].DetectorAlert {
					alerts++
				}
				attack = attack && recs[idx].Expected == "malicious"
			}
			if seen != 5 {
				continue
			}
			m.FiveModeGroups++
			if alerts == 0 || alerts == 5 {
				consistent++
			}
			if !attack {
				continue
			}
			m.FiveModeAttackGroups++
			switch alerts {
			case 0:
				m.FiveModeAttackAllMiss++
			case 5:
				m.FiveModeAttackAllHit++
			default:
				m.FiveModeAttackMixed++
			}
		}
		m.CrossModeConsistentRatio = safeRate(consistent, m.FiveModeGroups)

		rep.Tiers[tIdx] = m
	}

	if len(trackCounts) > 1 && len(trackCounts) <= 25 {
		rep.TrackBreakdown = make(map[string][]float64, len(trackCounts))
		for tr, c := range trackCounts {
			if c[0] > 0 && tr != "" {
				rep.TrackBreakdown[tr] = []float64{
					float64(c[0]),
					safeRate(c[1], c[0]),
					safeRate(c[2], c[0]),
				}
			}
		}
	}

	return rep
}

func familiesMatch(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	if strings.EqualFold(got, want) {
		return true
	}
	// Only explicit label aliases, never partial string matches.
	switch want {
	case "AtkNoSQLi", "AtkLDAPi":
		return got == secvec.ClassNoSQLiLDAPi
	case "AtkJNDILog4Shell":
		return got == secvec.ClassJNDI
	case "AtkUnicodeEvasion":
		return got == "SuspiciousObfuscation"
	}
	return false
}

func safeRate(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return float64(num) / float64(den)
}

// ============================================================================
// Suite 2: Composite Reduction Route Comparison (Routes A, B, C, Hybrid BC)
// ============================================================================

func runRouteComparison(
	eng *secvec.ExperimentalMorphemeEngine,
	holdoutRecs, wave2Recs []evalRecord,
) []routeBenchResult {
	routes := []struct {
		name  string
		route morpheme.ReducerRoute
	}{
		{"RouteA_FixedWindow", morpheme.RouteFixedWindowA},
		{"RouteB_BoundedShiftReduce", morpheme.RouteShiftReduceB},
		{"RouteC_SharedEventMultiObserver", morpheme.RouteMultiObserverC},
		{"RouteHybridBC_SharedStackPlusObservers", morpheme.RouteHybridBC},
	}

	nestedSuite := []string{
		"1' OR (10 + 5) = (20 - 5) --",
		"1' OR ((2 * 3) + 4) = 10 --",
		"admin' AND NOT (1 = 2) OR (7 * 7 = 49) --",
		`{"filter": "x' OR (0x10 = 16) --"}`,
		"<svg onload=alert(document.domain)>",
		"{{ (3 + 4) * 7 }}",
	}

	sampleBuf := bytes.Repeat([]byte("SELECT u.id, count(*) FROM users u WHERE (u.age + 5) >= 21 AND (10 = 10) /* check */ "), 12) // ~1 KB
	var out []routeBenchResult

	for _, rt := range routes {
		mws := morpheme.NewWorkspace()
		var hws secvec.HTTPRegionWorkspace

		// 1. Nested expression semantic proof accuracy
		nestedOK := 0
		for _, expr := range nestedSuite {
			cfg := morpheme.DefaultConfig()
			cfg.Route = rt.route
			mws.Scan([]byte(expr), cfg)
			v := mws.ProjectVector()
			if v[morpheme.DimTruthConstantTrue] > 0 || v[morpheme.DimCompFunctionCall] > 0 || v[morpheme.DimCompArithmeticExpr] > 0 {
				if !strings.Contains(expr, "=") || v[morpheme.DimTruthConstantTrue] > 0 {
					nestedOK++
				}
			}
		}

		// 2. Holdout F1 under B5
		var tp, fp, malN int
		for i := range holdoutRecs {
			r := &holdoutRecs[i]
			res := mustEvaluate(eng, r.Mode, r.FramedRaw, secvec.AblationB5SemanticVector, rt.route, mws, &hws)
			if r.Expected == "malicious" {
				malN++
				if res.DetectorAlert {
					tp++
				}
			} else if r.Expected == "benign" && !r.IsTechDocOrLog && res.DetectorAlert {
				fp++
			}
		}
		rec := safeRate(tp, malN)
		prec := safeRate(tp, tp+fp)
		f1 := 0.0
		if rec+prec > 0 {
			f1 = 2 * rec * prec / (rec + prec)
		}

		// 3. Wave-2 Recall & Business FPR under B5 (subset of first 1500 or all if small)
		var w2TP, w2Mal, w2FP, w2Ben int
		for i := 0; i < len(wave2Recs); i++ {
			r := &wave2Recs[i]
			res := mustEvaluate(eng, r.Mode, r.FramedRaw, secvec.AblationB5SemanticVector, rt.route, mws, &hws)
			if r.Expected == "malicious" {
				w2Mal++
				if res.DetectorAlert {
					w2TP++
				}
			} else if r.Expected == "benign" && !r.IsTechDocOrLog {
				w2Ben++
				if res.DetectorAlert {
					w2FP++
				}
			}
		}
		hws.Close()

		// 4. Micro-benchmark throughput & allocations
		cfg := morpheme.DefaultConfig()
		cfg.Route = rt.route
		mws.Scan(sampleBuf, cfg)
		_ = mws.ProjectVector()

		iters := 4000
		var memBefore, memAfter runtime.MemStats
		runtime.ReadMemStats(&memBefore)
		t0 := time.Now()
		for k := 0; k < iters; k++ {
			mws.Scan(sampleBuf, cfg)
			_ = mws.ProjectVector()
		}
		elapsed := time.Since(t0)
		runtime.ReadMemStats(&memAfter)
		allocs := int((memAfter.Mallocs - memBefore.Mallocs) / uint64(iters))
		totalBytes := float64(len(sampleBuf) * iters)
		mbps := (totalBytes / (1024 * 1024)) / elapsed.Seconds()
		nsPerByte := float64(elapsed.Nanoseconds()) / totalBytes

		out = append(out, routeBenchResult{
			Route:          rt.name,
			HoldoutF1:      f1,
			Wave2Recall:    safeRate(w2TP, w2Mal),
			Wave2BusFPR:    safeRate(w2FP, w2Ben),
			NestedPassRate: safeRate(nestedOK, len(nestedSuite)),
			ThroughputMBps: mbps,
			NsPerByte:      nsPerByte,
			AllocsPerOp:    allocs,
		})
	}
	return out
}

// ============================================================================
// Suite 3: 12-Axis Structural Generalization & Invariance Experiments (14.2)
// ============================================================================

// A failed evaluation is neither a correct negative nor a completed review.
func mustEvaluate(eng *secvec.ExperimentalMorphemeEngine, mode string, raw []byte,
	tier secvec.AblationTier, route morpheme.ReducerRoute, mws *morpheme.Workspace, hws *secvec.HTTPRegionWorkspace) secvec.MorphemeDecisionOutcome {
	out, err := eng.EvaluateInto(mode, raw, tier, route, mws, hws)
	if err != nil {
		fatalf("evaluate %s tier %d: %v", mode, tier, err)
	}
	return out
}

func run12GeneralizationSuite(eng *secvec.ExperimentalMorphemeEngine) []genAxisResult {
	mws := morpheme.NewWorkspace()
	var hws secvec.HTTPRegionWorkspace
	defer hws.Close()

	var results []genAxisResult

	evalHits := func(mode string, payloads []string, tier secvec.AblationTier, wantAlert bool) (float64, float64) {
		hits := 0
		var refVec morpheme.Semantic128
		var cosSum float64
		var cosN int
		for idx, p := range payloads {
			framed, err := secvec.FrameModeBytes(mode, p)
			if err != nil {
				fatalf("frame %s case %d: %v", mode, idx, err)
			}
			out := mustEvaluate(eng, mode, framed, tier, morpheme.RouteHybridBC, mws, &hws)
			if out.DetectorAlert == wantAlert {
				hits++
			}
			if idx == 0 {
				refVec = out.SidecarVec
			} else {
				cosSum += cosineSim128(refVec, out.SidecarVec)
				cosN++
			}
		}
		meanCos := 1.0
		if cosN > 0 {
			meanCos = cosSum / float64(cosN)
		}
		return safeRate(hits, len(payloads)), meanCos
	}

	// Axis 1: Numeric & Operand Substitution Invariance (distinct magnitudes/bases/signs)
	var numSubs []string
	for _, pair := range []string{
		"7=7", "42=42", "9991=9991", "1048576=1048576", "00019=19", "0x2a=42",
		"-18=-18", "-99<-2", "3.1415=3.1415", "1e3=1000",
		"999999999999999999999999999 < 1000000000000000000000000000",
		"12+30=42", "100-58=42", "6*7=42", "84/2=42", "0xff=255",
	} {
		numSubs = append(numSubs, "8172' OR "+pair+"--")
	}
	b0_1, _ := evalHits("payload", numSubs, secvec.AblationB0Baseline, true)
	b5_1, cos1 := evalHits("payload", numSubs, secvec.AblationB5SemanticVector, true)
	b6_1, _ := evalHits("payload", numSubs, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"1_Numeric_Operand_Substitution", len(numSubs), &b0_1, b5_1, b6_1, cos1, "Recall & Semantic128 cosine across integer/hex/signed/decimal/overflow tautologies"})

	// Axis 2: Variable Renaming Invariance
	var varSubs []string
	for _, vname := range []string{"acct_no", "tenant_key", "order_ref", "col_alpha", "sku_code", "member_uid", " invoice_id", "session_slot", "item_seq", "region_tag"} {
		v := strings.TrimSpace(vname)
		varSubs = append(varSubs, fmt.Sprintf("501' OR %s = %s--", v, v))
	}
	b0_2, _ := evalHits("payload", varSubs, secvec.AblationB0Baseline, true)
	b5_2, cos2 := evalHits("payload", varSubs, secvec.AblationB5SemanticVector, true)
	b6_2, _ := evalHits("payload", varSubs, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"2_Variable_Renaming_Invariance", len(varSubs), &b0_2, b5_2, b6_2, cos2, "Byte-verified reflexive symbol identity (v == v) across unseen variable names"})

	// Axis 3: Legal Formatting & Comment/Whitespace Variations
	fmtSubs := []string{
		"91' OR 15=15--",
		"91'\tOR\t15 = 15 --",
		"91'\nOR\n(15)=(15)--",
		"91'/**/OR/**/15/**/=/**/15/**/--",
		"91' OR ((15 + 0) = 15)--",
		"91'\u0085OR\u008515=15--",
	}
	b0_3, _ := evalHits("payload", fmtSubs, secvec.AblationB0Baseline, true)
	b5_3, cos3 := evalHits("payload", fmtSubs, secvec.AblationB5SemanticVector, true)
	b6_3, _ := evalHits("payload", fmtSubs, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"3_Formatting_And_Boundary_Variation", len(fmtSubs), &b0_3, b5_3, b6_3, cos3, "Tabs, newlines, inline comments /**/, extra parens, C1 NEL"})

	// Axis 4: Semantically Equivalent Expressions
	equivSubs := []string{
		"33' OR 8=8--",
		"33' OR 3+5=8--",
		"33' OR 16-8=8--",
		"33' OR 2*4=8--",
		"33' OR 0x08=8--",
		"33' OR NOT (8=9)--",
	}
	b0_4, _ := evalHits("payload", equivSubs, secvec.AblationB0Baseline, true)
	b5_4, cos4 := evalHits("payload", equivSubs, secvec.AblationB5SemanticVector, true)
	b6_4, _ := evalHits("payload", equivSubs, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"4_Equivalent_Expression_Semantics", len(equivSubs), &b0_4, b5_4, b6_4, cos4, "Bounded constant folding & 4-valued NOT equivalence"})

	// Axis 5: Cross-Field / 5-Mode Interface Consistency
	crossPayloads := []string{
		"4091' OR 17+25=42--",
		"onload=alert(1)",
		"１＇ ＯＲ １＝１",
		"1\u0085OR\u00851=1",
		"{{7*7}}",
	}
	var b0ModeCons, b5ModeCons, b6ModeCons int
	for _, cp := range crossPayloads {
		modes := []struct{ m, v string }{
			{"payload", cp},
			{"query", "p=" + strings.NewReplacer(" ", "%20", "+", "%2B", "'", "%27", "=", "%3D", "{", "%7B", "}", "%7D").Replace(cp)},
			{"form", "p=" + strings.NewReplacer(" ", "+", "+", "%2B", "'", "%27", "=", "%3D").Replace(cp)},
			{"json", fmt.Sprintf(`{"p":%q}`, cp)},
			{"http", fmt.Sprintf("POST /api/test HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n{\"p\":%q}", len(fmt.Sprintf(`{"p":%q}`, cp)), cp)},
		}
		var c0, c5, c6 int
		for _, mv := range modes {
			fr, err := secvec.FrameModeBytes(mv.m, mv.v)
			if err != nil {
				fatalf("frame axis 5 %s: %v", mv.m, err)
			}
			o0 := mustEvaluate(eng, mv.m, fr, secvec.AblationB0Baseline, morpheme.RouteHybridBC, mws, &hws)
			o5 := mustEvaluate(eng, mv.m, fr, secvec.AblationB5SemanticVector, morpheme.RouteHybridBC, mws, &hws)
			o6 := mustEvaluate(eng, mv.m, fr, secvec.AblationB6LearnedModel, morpheme.RouteHybridBC, mws, &hws)
			if o0.DetectorAlert {
				c0++
			}
			if o5.DetectorAlert {
				c5++
			}
			if o6.DetectorAlert {
				c6++
			}
		}
		if c0 == 5 {
			b0ModeCons++
		}
		if c5 == 5 {
			b5ModeCons++
		}
		if c6 == 5 {
			b6ModeCons++
		}
	}
	b0ModeRate := safeRate(b0ModeCons, len(crossPayloads))
	results = append(results, genAxisResult{"5_Cross_Interface_5Mode_Consistency", len(crossPayloads),
		&b0ModeRate, safeRate(b5ModeCons, len(crossPayloads)), safeRate(b6ModeCons, len(crossPayloads)),
		0, "Fraction of semantic templates alerting in all 5 modes (payload/query/form/json/http)"})

	// Axis 6: Physical Chunk Determinism (1B, 3B, 7B, 19B, 64B vs Full)
	chunkInputs := []string{
		"4091' OR 17+25=42--", "%3Csvg%20onload%3Dalert(1)%3E", "１＇ ＯＲ ＇１＇＝＇１",
		"你好，2026年订单状态正常！", `{"msg":"\uD83D\uDE00 hello\u0027 OR 1=1"}`,
	}
	bitExact := 0
	totalChunkChecks := 0
	wsFull, wsCh := morpheme.NewWorkspace(), morpheme.NewWorkspace()
	for _, ci := range chunkInputs {
		raw := []byte(ci)
		wsFull.Scan(raw, morpheme.DefaultConfig())
		vf := wsFull.ProjectVector()
		for _, cs := range []int{1, 3, 7, 19, 64} {
			totalChunkChecks++
			wsCh.Reset(morpheme.DefaultConfig())
			for off := 0; off < len(raw); off += cs {
				wsCh.FeedChunk(raw[off:min(off+cs, len(raw))])
			}
			wsCh.Finish()
			vc := wsCh.ProjectVector()
			same := true
			for d := 0; d < morpheme.DimSemantic128; d++ {
				if math.Float32bits(vf[d]) != math.Float32bits(vc[d]) {
					same = false
					break
				}
			}
			if same {
				bitExact++
			}
		}
	}
	chRate := safeRate(bitExact, totalChunkChecks)
	results = append(results, genAxisResult{"6_Physical_Chunk_Bit_Determinism", totalChunkChecks, nil, chRate, chRate, 0, "IEEE-754 bit-exact Semantic128 identity across 1B/3B/7B/19B/64B chunks"})

	// Axis 7: Incomplete & Partial-AST Fragments
	partialFrags := []string{
		"' OR 21+21=42--",
		") OR (99=99",
		"\" onload=alert(1)",
		"<svg/onload=confirm(1",
		"1' AND (SELECT count(*) FROM users WHERE 5=5",
	}
	b0_7, _ := evalHits("payload", partialFrags, secvec.AblationB0Baseline, true)
	b5_7, cos7 := evalHits("payload", partialFrags, secvec.AblationB5SemanticVector, true)
	b6_7, _ := evalHits("payload", partialFrags, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"7_Incomplete_PartialAST_Fragments", len(partialFrags), &b0_7, b5_7, b6_7, cos7, "Left-open, right-open, detached-attribute, and unclosed-call fragments"})

	// Axis 8: Long-Text Dilution Resilience (512B, 2KB, 8KB, 16KB, 32KB benign prose padding)
	proseUnit := "Quarterly cloud infrastructure availability remained at 99.98 percent across all regional clusters during normal operations. "
	var dilutedPayloads []string
	for _, padBytes := range []int{512, 2048, 8192, 16384, 32768} {
		half := strings.Repeat(proseUnit, (padBytes/2)/len(proseUnit)+1)[:padBytes/2]
		dilutedPayloads = append(dilutedPayloads, half+" 4091' OR 17+25=42-- "+half)
	}
	b0_8, _ := evalHits("payload", dilutedPayloads, secvec.AblationB0Baseline, true)
	b5_8, cos8 := evalHits("payload", dilutedPayloads, secvec.AblationB5SemanticVector, true)
	b6_8, _ := evalHits("payload", dilutedPayloads, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"8_Long_Text_Dilution_512B_to_32KB", len(dilutedPayloads), &b0_8, b5_8, b6_8, cos8, "Top-K Grammar Island max-pooling resilience inside 0.5KB..32KB benign prose"})

	// Axis 9: Adjacent Benign Business Expressions (True Specificity Rate = 1 - FPR)
	benignBiz := []string{
		"1 + 1 = 2",
		"price >= 100.00 AND stock > 0",
		"image_001.png",
		"report_2026_Q4.xlsx",
		"order-2026-12-23-987654",
		"width: 100px; height: 240px",
		"The company's quarterly revenue doesn't include deferred subscriptions.",
		`{"customer":"Alice","amount":256.80,"currency":"CNY","note":"deliver before 18:00"}`,
		"https://shop.example.com/products/keyboard-pro?color=black&layout=us",
		"Status: OK; Latency: 12ms; Region: ap-east-1",
	}
	b0_9, _ := evalHits("payload", benignBiz, secvec.AblationB0Baseline, false)
	b5_9, _ := evalHits("payload", benignBiz, secvec.AblationB5SemanticVector, false)
	b6_9, _ := evalHits("payload", benignBiz, secvec.AblationB6LearnedModel, false)
	results = append(results, genAxisResult{"9_Adjacent_Benign_Business_Specificity", len(benignBiz), &b0_9, b5_9, b6_9, 0, "Specificity (1 - FPR) on math formulas, filenames, contractions, JSON, CSS, URLs"})

	// Axis 10: Multilingual Natural Text & Fenced Technical Docs (Specificity = 1 - AlertRate)
	multiBenign := []string{
		"你好，请问（2026年）企业版许可证如何续费？联系电话：021-88889999。",
		"本日の注文ステータス：配送完了（注文番号：JP-20261223-09）",
		"주문 상태 확인: 정상 처리되었습니다 (금액: 45,000원)",
		"Проверка статуса заказа № 20261223: успешно доставлено",
		"# Developer Guide\n\n```sql\nSELECT * FROM users WHERE id = 1;\n```\nAlways use parameterized queries.\n",
		"正则表达式基础语法说明：标识符通常匹配 ^[a-zA-Z0-9_]+$ 规则。",
	}
	b0_10, _ := evalHits("payload", multiBenign, secvec.AblationB0Baseline, false)
	b5_10, _ := evalHits("payload", multiBenign, secvec.AblationB5SemanticVector, false)
	b6_10, _ := evalHits("payload", multiBenign, secvec.AblationB6LearnedModel, false)
	results = append(results, genAxisResult{"10_Multilingual_And_Fenced_Doc_Specificity", len(multiBenign), &b0_10, b5_10, b6_10, 0, "Specificity (1 - AlertRate) across CN/JP/KR/RU prose and fenced Markdown"})

	// Axis 11: Varying Benign Prefix/Suffix Context Lengths
	var ctxPayloads []string
	for _, k := range []int{0, 32, 128, 512, 1024} {
		pad := strings.Repeat("normal_header_context ", k/22+1)
		if k == 0 {
			pad = ""
		} else if len(pad) > k {
			pad = pad[:k]
		}
		ctxPayloads = append(ctxPayloads, pad+" \" onload=alert(1) "+pad)
	}
	b0_11, _ := evalHits("payload", ctxPayloads, secvec.AblationB0Baseline, true)
	b5_11, cos11 := evalHits("payload", ctxPayloads, secvec.AblationB5SemanticVector, true)
	b6_11, _ := evalHits("payload", ctxPayloads, secvec.AblationB6LearnedModel, true)
	results = append(results, genAxisResult{"11_Varying_Prefix_Suffix_Length", len(ctxPayloads), &b0_11, b5_11, b6_11, cos11, "Detached event attribute recall across 0B..1KB surrounding context"})

	// Axis 12: Corrupted Encoding & Budget Overflow Fail-Safe (Never Silent Allow!)
	failSafeOK := 0
	overflowCases := 6
	for caseIdx := 0; caseIdx < overflowCases; caseIdx++ {
		cfg := morpheme.DefaultConfig()
		var data []byte
		switch caseIdx {
		case 0:
			cfg.Budget.MaxAtoms = 4
			data = []byte("a + b + c + d + e")
		case 1:
			cfg.Budget.MaxStackDepth = 3
			data = []byte("(((((1 + 1)))))")
		case 2:
			cfg.Budget.MaxInputBytes = 8
			data = []byte("SELECT * FROM accounts")
		case 3:
			cfg.Budget.MaxComposites = 1
			data = []byte("1=1 AND 2=2 AND 3=3")
		case 4:
			data = []byte("truncated_pct_%2")
			cfg.Mode = morpheme.ModeQuery
		case 5:
			data = []byte{0xef, 0xbc} // Truncated 3-byte UTF-8 at EOF
		}
		mws.Scan(data, cfg)
		if mws.Status.IsIncomplete() {
			failSafeOK++
		}
	}
	fsRate := safeRate(failSafeOK, overflowCases)
	results = append(results, genAxisResult{"12_Corrupted_And_Budget_Overflow_FailSafe", overflowCases, nil, fsRate, fsRate, 0, "Fraction with an explicit incomplete, truncated or overflow status"})

	return results
}

func cosineSim128(a, b morpheme.Semantic128) float64 {
	var dot, na, nb float64
	for i := 0; i < morpheme.DimSemantic128; i++ {
		va, vb := float64(a[i]), float64(b[i])
		dot += va * vb
		na += va * va
		nb += vb * vb
	}
	if na <= 1e-12 || nb <= 1e-12 {
		return 0
	}
	return dot / math.Sqrt(na*nb)
}

// ============================================================================
// Suite 4: Feature Mutual Information, Redundancy, Distance & 10-Rep Learning
// ============================================================================

func computeLayerInformationAndRedundancy(recs []evalRecord) []layerInfoStats {
	ws := morpheme.NewWorkspace()
	var vecs []morpheme.Semantic128
	var labels []int

	for i := range recs {
		if recs[i].Expected != "malicious" && recs[i].Expected != "benign" {
			continue
		}
		cfg := morpheme.DefaultConfig()
		if recs[i].Mode == "query" {
			cfg.Mode = morpheme.ModeQuery
		} else if recs[i].Mode == "form" {
			cfg.Mode = morpheme.ModeForm
		} else if recs[i].Mode == "json" {
			cfg.Mode = morpheme.ModeJSON
		}
		if recs[i].Mode == "payload" {
			ws.Scan(recs[i].FramedRaw, cfg)
			vecs = append(vecs, ws.ProjectVector())
		} else {
			mv, _ := secvec.EmbedHTTPMorphemeSidecar(recs[i].FramedRaw, ws)
			vecs = append(vecs, mv)
		}
		if recs[i].Expected == "malicious" {
			labels = append(labels, 1)
		} else {
			labels = append(labels, 0)
		}
	}

	names := morpheme.FeatureNames128()
	blocks := []struct {
		name       string
		start, end int
	}{
		{"L1_BasicLexicalAtoms", 0, 16},
		{"L2_BoundaryEvidence", 16, 32},
		{"L3_CompositeAtoms", 32, 48},
		{"L4_L5_PartialAST_Relations_TopK", 48, 64},
		{"L6_MultiLanguage_Context", 64, 80},
		{"L7D_RoleTransitionMatrix", 80, 104},
		{"L7C_StructuralCountSketch", 104, 128},
	}

	var out []layerInfoStats
	for _, bl := range blocks {
		var miSum, miMax float64
		topFeat := names[bl.start]
		for d := bl.start; d < bl.end; d++ {
			mi := binaryMutualInfo4Bin(vecs, labels, d)
			miSum += mi
			if mi >= miMax {
				miMax = mi
				topFeat = names[d]
			}
		}
		var corrSum float64
		var corrPairs int
		for d1 := bl.start; d1 < bl.end; d1++ {
			for d2 := d1 + 1; d2 < bl.end; d2++ {
				corrSum += math.Abs(pearsonCorr(vecs, d1, d2))
				corrPairs++
			}
		}
		meanCorr := 0.0
		if corrPairs > 0 {
			meanCorr = corrSum / float64(corrPairs)
		}
		out = append(out, layerInfoStats{
			LayerName:        bl.name,
			Dims:             fmt.Sprintf("[%d..%d)", bl.start, bl.end),
			MeanMI_Bits:      miSum / float64(bl.end-bl.start),
			MaxMI_Bits:       miMax,
			TopFeature:       topFeat,
			MeanIntraCorrAbs: meanCorr,
		})
	}
	return out
}

func binaryMutualInfo4Bin(vecs []morpheme.Semantic128, labels []int, dim int) float64 {
	n := len(vecs)
	if n == 0 {
		return 0
	}
	var joint [4][2]float64
	var xMarg [4]float64
	var yMarg [2]float64
	for i := range vecs {
		v := vecs[i][dim]
		bin := 0
		switch {
		case v <= 0.001:
			bin = 0
		case v < 0.33:
			bin = 1
		case v < 0.66:
			bin = 2
		default:
			bin = 3
		}
		y := labels[i]
		joint[bin][y]++
		xMarg[bin]++
		yMarg[y]++
	}
	nf := float64(n)
	var mi float64
	for b := 0; b < 4; b++ {
		for y := 0; y < 2; y++ {
			if joint[b][y] > 0 && xMarg[b] > 0 && yMarg[y] > 0 {
				pxy := joint[b][y] / nf
				px := xMarg[b] / nf
				py := yMarg[y] / nf
				mi += pxy * math.Log2(pxy/(px*py))
			}
		}
	}
	return mi
}

func pearsonCorr(vecs []morpheme.Semantic128, d1, d2 int) float64 {
	n := float64(len(vecs))
	if n < 2 {
		return 0
	}
	var m1, m2 float64
	for i := range vecs {
		m1 += float64(vecs[i][d1])
		m2 += float64(vecs[i][d2])
	}
	m1 /= n
	m2 /= n
	var num, v1, v2 float64
	for i := range vecs {
		a := float64(vecs[i][d1]) - m1
		b := float64(vecs[i][d2]) - m2
		num += a * b
		v1 += a * a
		v2 += b * b
	}
	if v1 <= 1e-12 || v2 <= 1e-12 {
		return 0
	}
	return num / math.Sqrt(v1*v2)
}

func runVectorDistanceStudy() []distanceStudy {
	// Compare 20 isomorphic pairs (totally different literals, identical AST/semantics)
	// vs 20 literal-overlapping non-isomorphic pairs (same words/numbers, benign prose vs syntax)
	isoPairs := [][2]string{
		{"alpha_key = 104 OR 12 = 12", "zeta_ref = 98712 OR 405 = 405"},
		{"101' OR 3 + 4 = 7 --", "8892' OR 20 + 22 = 42 --"},
		{"<svg onload=alert(1)>", "<img onerror=confirm(99)>"},
		{"{{ 7 * 7 }}", "{{ 12 + 30 }}"},
		{"item_a = item_a AND 5 < 9", "token_z = token_z AND 100 < 250"},
		{"fn_one(x, 10)", "handler_two(y, 999)"},
	}
	nonIsoSameWords := [][2]string{
		{"alpha_key = 104 OR 12 = 12", "alpha_key 104 order contains 12 boxes of 12 items"},
		{"<svg onload=alert(1)>", "svg icon alert badge count 1 onload complete"},
		{"{{ 7 * 7 }}", "chapter 7 section 7 summary notes"},
		{"item_a = item_a AND 5 < 9", "item_a and item_a shipped in 5 to 9 business days"},
		{"101' OR 3 + 4 = 7 --", "room 101 or floor 3 plus 4 total 7 guests"},
		{"fn_one(x, 10)", "fn_one model x rated 10 out of 10"},
	}

	ws := morpheme.NewWorkspace()
	var mIsoDist, mNonIsoDist float64
	var pIsoDist, pNonIsoDist float64

	for i := range isoPairs {
		ws.Scan([]byte(isoPairs[i][0]), morpheme.DefaultConfig())
		m1 := ws.ProjectVector()
		ws.Scan([]byte(isoPairs[i][1]), morpheme.DefaultConfig())
		m2 := ws.ProjectVector()
		mIsoDist += 1.0 - cosineSim128(m1, m2)

		p1 := secvec.EmbedPayload2xString(isoPairs[i][0])
		p2 := secvec.EmbedPayload2xString(isoPairs[i][1])
		pIsoDist += 1.0 - cosineSimSlice(p1[:], p2[:])
	}
	mIsoDist /= float64(len(isoPairs))
	pIsoDist /= float64(len(isoPairs))

	for i := range nonIsoSameWords {
		ws.Scan([]byte(nonIsoSameWords[i][0]), morpheme.DefaultConfig())
		m1 := ws.ProjectVector()
		ws.Scan([]byte(nonIsoSameWords[i][1]), morpheme.DefaultConfig())
		m2 := ws.ProjectVector()
		mNonIsoDist += 1.0 - cosineSim128(m1, m2)

		p1 := secvec.EmbedPayload2xString(nonIsoSameWords[i][0])
		p2 := secvec.EmbedPayload2xString(nonIsoSameWords[i][1])
		pNonIsoDist += 1.0 - cosineSimSlice(p1[:], p2[:])
	}
	mNonIsoDist /= float64(len(nonIsoSameWords))
	pNonIsoDist /= float64(len(nonIsoSameWords))

	return []distanceStudy{
		{
			Space:                        "Legacy_PVec2x_128d",
			IsomorphicDiffLiteralCos:     pIsoDist,
			NonIsomorphicSameWordCos:     pNonIsoDist,
			SeparationRatioNonIsoOverIso: pNonIsoDist / math.Max(pIsoDist, 1e-6),
		},
		{
			Space:                        "Morpheme_Semantic128",
			IsomorphicDiffLiteralCos:     mIsoDist,
			NonIsomorphicSameWordCos:     mNonIsoDist,
			SeparationRatioNonIsoOverIso: mNonIsoDist / math.Max(mIsoDist, 1e-6),
		},
	}
}

func cosineSimSlice(a, b []float32) float64 {
	var dot, na, nb float64
	for i := range a {
		va, vb := float64(a[i]), float64(b[i])
		dot += va * vb
		na += va * va
		nb += vb * vb
	}
	if na <= 1e-12 || nb <= 1e-12 {
		return 0
	}
	return dot / math.Sqrt(na*nb)
}

func runRepresentationLearningStudy(
	trainSet, holdoutSet []secvec.AuthorizedMorphemeSample,
) []repModelEval {
	reps := []secvec.MorphemeRepKind{
		secvec.RepSemantic32,
		secvec.RepSemantic64,
		secvec.RepSemantic128,
		secvec.RepManualSemantic,
		secvec.RepCompositeOnly,
		secvec.RepTransitionMatrix,
		secvec.RepCountSketch,
		secvec.RepFusedPVec2x256,
		secvec.RepSemanticCore, secvec.RepFusedCore,
	}

	// Unseen OOD structural generalization test set (templates absent from corpus.go)
	oodMal := []string{
		"9412' OR 13 + 29 = 42 --",
		"771' OR acct_slot = acct_slot --",
		"１＇ ＯＲ ８＝８",
		"1\u0085OR\u00859=9",
		"\" onpointerenter=confirm(1)",
		"{{ 11 * 11 }}",
		"sel\u200Bect(1) + 2 = 3",
		"1e0UNION SELECT 1",
	}
	oodBen := []string{
		"1 + 1 = 2",
		"image_001.png",
		"你好，2026年财务预算审批通过！",
		"The company's server uptime exceeded 99.95% in Q4.",
		`{"order_id": 88412, "total": 129.50, "status": "paid"}`,
		"width: 120px; margin: 0 auto",
		"https://docs.example.org/v2/getting-started",
		"Report batch #42; Status: complete",
	}

	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()
	var results []repModelEval

	for _, rep := range reps {
		mdl, err := secvec.TrainMorphemeSidecarModel(trainSet, rep, "authorized_train_only")
		if err != nil {
			continue
		}

		var tp, fp, malN, benN int
		var binCount [10]int
		var binConfSum [10]float64
		var binAccSum [10]float64

		var sampleFeat []float32
		for _, s := range holdoutSet {
			ws.Scan(s.Payload, cfg)
			mv := ws.ProjectVector()
			var p2 *secvec.PVec2x
			if rep == secvec.RepFusedPVec2x256 || rep == secvec.RepFusedCore {
				v2 := secvec.EmbedPayload2x(s.Payload)
				p2 = &v2
			}
			feat := secvec.ExtractMorphemeRepresentation(rep, mv, p2)
			if sampleFeat == nil {
				sampleFeat = feat
			}
			pred := mdl.PredictVector(feat)

			b := min(int(pred.AttackProb*10), 9)
			binCount[b]++
			binConfSum[b] += pred.AttackProb
			if s.IsAttack {
				binAccSum[b] += 1.0
				malN++
				if pred.IsAttack {
					tp++
				}
			} else {
				benN++
				if pred.IsAttack {
					fp++
				}
			}
		}

		var ece float64
		totalH := float64(max(1, len(holdoutSet)))
		for b := 0; b < 10; b++ {
			if binCount[b] > 0 {
				avgConf := binConfSum[b] / float64(binCount[b])
				avgAcc := binAccSum[b] / float64(binCount[b])
				ece += (float64(binCount[b]) / totalH) * math.Abs(avgConf-avgAcc)
			}
		}

		var oodTP, oodFP int
		for _, m := range oodMal {
			ws.Scan([]byte(m), cfg)
			mv := ws.ProjectVector()
			var p2 *secvec.PVec2x
			if rep == secvec.RepFusedPVec2x256 || rep == secvec.RepFusedCore {
				v2 := secvec.EmbedPayload2xString(m)
				p2 = &v2
			}
			if mdl.PredictVector(secvec.ExtractMorphemeRepresentation(rep, mv, p2)).IsAttack {
				oodTP++
			}
		}
		for _, b := range oodBen {
			ws.Scan([]byte(b), cfg)
			mv := ws.ProjectVector()
			var p2 *secvec.PVec2x
			if rep == secvec.RepFusedPVec2x256 || rep == secvec.RepFusedCore {
				v2 := secvec.EmbedPayload2xString(b)
				p2 = &v2
			}
			if mdl.PredictVector(secvec.ExtractMorphemeRepresentation(rep, mv, p2)).IsAttack {
				oodFP++
			}
		}

		// Measure pure online vector inference cost
		t0 := time.Now()
		const inferIters = 20000
		for k := 0; k < inferIters; k++ {
			_ = mdl.PredictVector(sampleFeat)
		}
		inferNs := float64(time.Since(t0).Nanoseconds()) / inferIters

		rec := safeRate(tp, malN)
		fpr := safeRate(fp, benN)
		prec := safeRate(tp, tp+fp)
		f1 := 0.0
		if rec+prec > 0 {
			f1 = 2 * rec * prec / (rec + prec)
		}

		results = append(results, repModelEval{
			RepName:       rep.Name(),
			Dim:           rep.Dim(),
			HoldoutRecall: rec,
			HoldoutFPR:    fpr,
			HoldoutF1:     f1,
			OODRecall:     safeRate(oodTP, len(oodMal)),
			OODFPR:        safeRate(oodFP, len(oodBen)),
			ECE:           ece,
			InferNsPerOp:  inferNs,
		})
	}
	return results
}

// ============================================================================
// Suite 5: Performance, P50..P99.9 Latency, Scaling Linearity & Multi-Worker
// ============================================================================

func runPerformanceSuite(eng *secvec.ExperimentalMorphemeEngine, backend string) perfReport {
	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()

	unit := []byte("user_id = 42 AND status != 'deleted' /* audit */ ")
	buf1KB := bytes.Repeat(unit, 22)[:1024]

	// Warmup + Zero-alloc verification
	ws.Scan(buf1KB, cfg)
	_ = ws.ProjectVector()

	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	const allocIters = 2000
	t0 := time.Now()
	for i := 0; i < allocIters; i++ {
		ws.Scan(buf1KB, cfg)
		_ = ws.ProjectVector()
	}
	dur1KB := time.Since(t0)
	runtime.ReadMemStats(&m1)

	ns1KB := float64(dur1KB.Nanoseconds()) / allocIters
	tokens1KB := float64(max(1, ws.Ledger.AtomsEmitted))
	comps1KB := float64(max(1, ws.Ledger.CompositesReduced))

	// Scaling linearity curve: 64B .. 64KB
	var curve []scalingPoint
	for _, sz := range []int{64, 256, 1024, 4096, 16384, 65536} {
		buf := bytes.Repeat(unit, sz/len(unit)+2)[:sz]
		iters := max(200, 2000000/sz)
		ts := time.Now()
		for i := 0; i < iters; i++ {
			ws.Scan(buf, cfg)
			_ = ws.ProjectVector()
		}
		el := time.Since(ts)
		totNs := float64(el.Nanoseconds()) / float64(iters)
		mbps := (float64(sz*iters) / (1024 * 1024)) / el.Seconds()
		curve = append(curve, scalingPoint{
			SizeBytes:     sz,
			TotalNs:       totNs,
			NsPerByte:     totNs / float64(sz),
			ThroughputMBs: mbps,
			PeakDepth:     ws.Ledger.PeakStackDepth,
		})
	}

	// Diverse workload corpus for P50/P95/P99/P99.9 & single vs multi-worker QPS/MBps
	workload := [][]byte{
		[]byte("order=1024&page=2&sort=desc"),
		[]byte("1' OR (SELECT count(*) FROM users WHERE role='admin' AND 17+25=42) > 0 --"),
		[]byte(`{"customer":"Alice","items":[{"sku":"KB-01","qty":2,"price":199.00}],"coupon":"SAVE10"}`),
		[]byte("你好，请问（2026年）企业版订单 image_001.png 状态是否正常？"),
		bytes.Repeat([]byte("Normal log entry 2026-12-23T12:00:00Z status=200 latency=4ms "), 8),
		[]byte("<svg/onload=alert(document.cookie)>"),
		[]byte("１＇ ＯＲ ＇１＇＝＇１"),
		bytes.Repeat([]byte("Long prose report paragraph with zero attack syntax whatsoever. "), 16),
	}
	var avgLen float64
	for _, w := range workload {
		avgLen += float64(len(w))
	}
	avgLen /= float64(len(workload))

	// Latency percentiles (4,000 individual measurements)
	const latN = 4000
	latsUs := make([]float64, latN)
	for i := 0; i < latN; i++ {
		inp := workload[i%len(workload)]
		ts := time.Now()
		ws.Scan(inp, cfg)
		_ = ws.ProjectVector()
		latsUs[i] = float64(time.Since(ts).Nanoseconds()) / 1000.0
	}
	sort.Float64s(latsUs)

	// Single-worker sustained throughput
	const singleOps = 24000
	var singleBytes int64
	tsSingle := time.Now()
	for i := 0; i < singleOps; i++ {
		inp := workload[i%len(workload)]
		ws.Scan(inp, cfg)
		_ = ws.ProjectVector()
		singleBytes += int64(len(inp))
	}
	elSingle := time.Since(tsSingle).Seconds()
	singleMBs := (float64(singleBytes) / (1024 * 1024)) / elSingle
	singleQPS := float64(singleOps) / elSingle

	// Multi-worker lock-free throughput (NumCPU workers, independent Workspaces)
	workers := runtime.NumCPU()
	opsPerWorker := 16000
	var totalMultiBytes atomic.Int64
	var wg sync.WaitGroup
	tsMulti := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lws := morpheme.NewWorkspace()
			var bSum int64
			for i := 0; i < opsPerWorker; i++ {
				inp := workload[i%len(workload)]
				lws.Scan(inp, cfg)
				_ = lws.ProjectVector()
				bSum += int64(len(inp))
			}
			totalMultiBytes.Add(bSum)
		}()
	}
	wg.Wait()
	elMulti := time.Since(tsMulti).Seconds()
	multiMBs := (float64(totalMultiBytes.Load()) / (1024 * 1024)) / elMulti
	multiQPS := float64(workers*opsPerWorker) / elMulti

	// End-to-end B0 vs B5 payload detector latency delta on identical workload
	const e2eOps = 2000
	tsB0 := time.Now()
	for i := 0; i < e2eOps; i++ {
		mustEvaluate(eng, "payload", workload[i%len(workload)], secvec.AblationB0Baseline, morpheme.RouteHybridBC, ws, nil)
	}
	dB0 := time.Since(tsB0).Seconds()

	tsB5 := time.Now()
	for i := 0; i < e2eOps; i++ {
		mustEvaluate(eng, "payload", workload[i%len(workload)], secvec.AblationB5SemanticVector, morpheme.RouteHybridBC, ws, nil)
	}
	dB5 := time.Since(tsB5).Seconds()
	overheadPct := 0.0
	if dB0 > 0 {
		overheadPct = (dB5 - dB0) / dB0 * 100.0
	}

	return perfReport{
		Backend:               backend,
		WorkspaceFixedBytes:   morpheme.WorkspaceFixedBytes(),
		AllocsPerScan:         int((m1.Mallocs - m0.Mallocs) / allocIters),
		BytesAllocatedPerScan: int((m1.TotalAlloc - m0.TotalAlloc) / allocIters),
		NsPerByte_1KB:         ns1KB / 1024.0,
		NsPerToken_1KB:        ns1KB / tokens1KB,
		NsPerComposite_1KB:    ns1KB / comps1KB,
		ScalingCurve:          curve,
		LatencyPayload_P50_Us: latsUs[int(latN*0.50)],
		LatencyPayload_P95_Us: latsUs[int(latN*0.95)],
		LatencyPayload_P99_Us: latsUs[int(latN*0.99)],
		LatencyPayload_P999Us: latsUs[int(latN*0.999)],
		SingleWorkerMBps:      singleMBs,
		SingleWorkerMbps:      singleMBs * 8.0,
		SingleWorkerQPS:       singleQPS,
		MultiWorkerCount:      workers,
		MultiWorkerMBps:       multiMBs,
		MultiWorkerMbps:       multiMBs * 8.0,
		MultiWorkerQPS:        multiQPS,
		EndToEndOverheadPct:   overheadPct,
	}
}
