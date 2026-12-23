// Command secvec-triage provides an offline full-chain X-ray diagnostic,
// automatic minimal-diff contrastive retriever, cross-family FP/FN root-cause
// clustering & ROI ranker, and incremental replay regression gate over SecVec
// and its streaming morpheme kernel (github.com/yaklang/secvec/triage).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/yaklang/secvec/triage"
)

func main() {
	var (
		inputFlag       = flag.String("input", "", "Direct payload or request text to diagnose")
		fileFlag        = flag.String("file", "", "Path to raw payload or raw HTTP request file")
		jsonlFlag       = flag.String("jsonl", "", "Path to JSONL batch file (triage JSONL or secvec-corpus records.jsonl)")
		modeFlag        = flag.String("mode", "payload", "Input framing mode: payload | query | form | json | http")
		expectedFlag    = flag.String("expected", "", "Expected ground-truth label: attack | benign")
		expectedFamFlag = flag.String("expected-family", "", "Optional expected CWE/attack class (e.g. AtkSQLi, AtkCMDi)")
		contrastFlag    = flag.String("contrast", "", "Optional minimal-edit counterpart (a field value in HTTP mode)")
		autoContrast    = flag.Bool("auto-contrast", true, "Automatically retrieve minimal-diff positive/negative twins from authorized train corpus")
		maxCasesFlag    = flag.Int("max-cases", 0, "Optional maximum cases to read from -jsonl (0 = all)")
		strideFlag      = flag.Int("stride", 1, "Optional deterministic sampling stride for -jsonl (1 = every row)")
		clusterSimFlag  = flag.Float64("cluster-sim", 0.80, "Semantic128 cosine similarity threshold for sub-clustering")
		showCasesFlag   = flag.Bool("show-cases", false, "Print individual X-ray reports after batch cluster summary")
		omitCasesJSON   = flag.Bool("omit-cases-json", false, "Omit per-case reports array from batch JSON output")
		tierFlag        = flag.String("tier", "B0", "Ablation tier (B0..B6) for -save-snapshot or -diff-baseline")
		saveSnapFlag    = flag.String("save-snapshot", "", "Save deterministic batch decision snapshot JSON to path")
		diffBaseFlag    = flag.String("diff-baseline", "", "Compare current -tier replay against saved baseline snapshot JSON")
		compareTiers    = flag.String("compare-tiers", "", "Compare two tiers on -jsonl batch, e.g. B0,B5 or B0,B6")
		failOnRegFlag   = flag.Bool("fail-on-regression", false, "Exit code 3 if replay diff detects lost hits, new FPs, or family drift")
		evalBenchFlag   = flag.Bool("eval-benchmark", false, "Run strictly train/eval-isolated quantitative diagnostic validation benchmark")
		corpusDirFlag   = flag.String("corpus-dir", "", "Optional path to secvec-corpus root for -eval-benchmark")
		outFlag         = flag.String("out", "", "Optional output file path (defaults to stdout)")
		jsonFlag        = flag.Bool("json", false, "Emit deterministic indented JSON output")
	)
	flag.Parse()

	outWriter := io.Writer(os.Stdout)
	if *outFlag != "" {
		f, err := os.Create(*outFlag)
		if err != nil {
			fatalf("create %s: %v", *outFlag, err)
		}
		defer f.Close()
		outWriter = f
	}

	// Mode 1: Self-contained quantitative validation benchmark
	if *evalBenchFlag {
		rep, err := triage.RunToolValidationBenchmark(*corpusDirFlag)
		if err != nil {
			fatalf("eval-benchmark: %v", err)
		}
		if *jsonFlag {
			writeJSON(outWriter, rep)
		} else {
			triage.RenderValidationBenchmark(outWriter, rep)
		}
		return
	}

	engOpts := triage.DefaultEngineOptions()
	engOpts.EnableAutoContrast = *autoContrast
	eng, err := triage.NewEngine(engOpts)
	if err != nil {
		fatalf("init diagnostic engine: %v", err)
	}

	// Mode 2: Batch JSONL (Clustering, Snapshot Export, Tier Ablation Diff, or Baseline Regression Gate)
	if *jsonlFlag != "" {
		cases, err := triage.LoadJSONLCases(*jsonlFlag, *maxCasesFlag, *strideFlag)
		if err != nil {
			fatalf("load jsonl: %v", err)
		}
		if len(cases) == 0 {
			fatalf("no diagnostic cases loaded from %s", *jsonlFlag)
		}

		curTier, err := triage.ParseAblationTier(*tierFlag)
		if err != nil {
			fatalf("%v", err)
		}

		if *saveSnapFlag != "" {
			snap := eng.CaptureSnapshot(cases, curTier, fmt.Sprintf("%s@%s", *jsonlFlag, curTier.String()))
			if err := triage.SaveSnapshotFile(*saveSnapFlag, snap); err != nil {
				fatalf("save snapshot: %v", err)
			}
		}

		if *compareTiers != "" {
			parts := strings.Split(*compareTiers, ",")
			if len(parts) != 2 {
				fatalf("-compare-tiers expects BASE,CAND (e.g. B0,B6), got %q", *compareTiers)
			}
			bt, err := triage.ParseAblationTier(parts[0])
			if err != nil {
				fatalf("%v", err)
			}
			ct, err := triage.ParseAblationTier(parts[1])
			if err != nil {
				fatalf("%v", err)
			}
			diff := eng.CompareTiers(cases, bt, ct)
			emitDiffAndCheckGate(outWriter, diff, *jsonFlag, *failOnRegFlag)
			return
		}

		if *diffBaseFlag != "" {
			baseSnap, err := triage.LoadSnapshotFile(*diffBaseFlag)
			if err != nil {
				fatalf("load baseline snapshot: %v", err)
			}
			candSnap := eng.CaptureSnapshot(cases, curTier, curTier.String())
			diff := triage.DiffSnapshots(baseSnap, candSnap)
			emitDiffAndCheckGate(outWriter, diff, *jsonFlag, *failOnRegFlag)
			return
		}

		batchRep := eng.DiagnoseBatch(cases, triage.BatchOptions{
			ClusterSimThreshold: *clusterSimFlag,
			OmitPerCaseReports:  *omitCasesJSON && *jsonFlag,
		})
		if *jsonFlag {
			writeJSON(outWriter, batchRep)
		} else {
			triage.RenderBatchReport(outWriter, batchRep, *showCasesFlag)
		}
		return
	}

	// Mode 3: Single-Sample Full-Chain X-Ray
	rawInput := *inputFlag
	if *fileFlag != "" {
		b, err := os.ReadFile(*fileFlag)
		if err != nil {
			fatalf("read %s: %v", *fileFlag, err)
		}
		rawInput = string(b)
	} else if rawInput == "" && flag.NArg() > 0 {
		rawInput = strings.Join(flag.Args(), " ")
	}

	if rawInput == "" {
		fmt.Fprintln(os.Stderr, "usage:")
		fmt.Fprintln(os.Stderr, "  1) Single X-Ray : secvec-triage -input <payload> [-mode payload|query|form|json|http] [-expected attack|benign] [-contrast <twin>] [-json]")
		fmt.Fprintln(os.Stderr, "  2) Batch Cluster: secvec-triage -jsonl <cases.jsonl> [-show-cases] [-json]")
		fmt.Fprintln(os.Stderr, "  3) Replay & Diff: secvec-triage -jsonl <cases.jsonl> -compare-tiers B0,B6 [-fail-on-regression] [-json]")
		fmt.Fprintln(os.Stderr, "  4) Tool Eval    : secvec-triage -eval-benchmark [-corpus-dir /path/to/secvec-corpus] [-json]")
		os.Exit(2)
	}

	rep := eng.Diagnose(triage.CaseInput{
		Mode:           *modeFlag,
		Expected:       *expectedFlag,
		ExpectedFamily: *expectedFamFlag,
		Input:          rawInput,
		Contrast:       *contrastFlag,
	})
	if *jsonFlag {
		writeJSON(outWriter, rep)
	} else {
		triage.RenderSingleReport(outWriter, rep)
	}
}

func emitDiffAndCheckGate(w io.Writer, diff triage.ReplayDiffReport, jsonOut, failOnReg bool) {
	if jsonOut {
		writeJSON(w, diff)
	} else {
		triage.RenderReplayDiff(w, diff)
	}
	if diff.InvalidComparison != "" {
		fatalf("cannot compare snapshots: %s", diff.InvalidComparison)
	}
	if failOnReg && diff.HasBlockingRegression {
		os.Exit(3)
	}
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fatalf("encode json: %v", err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "secvec-triage: "+format+"\n", args...)
	os.Exit(1)
}
