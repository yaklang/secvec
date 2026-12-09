// Command secvec-gen trains the v2 Matryoshka CWE/ATT&CK payload model (128d),
// HTTP Request/Response/Traffic models (128d), and Transport WireModel (256d)
// on template-isolated Train splits, verifies strict Holdout Macro-F1 & Hard-Negative
// FPR gates across 64d / 128d / 256d & downgraded models, and writes ./assets/*.svmodel.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yaklang/secvec"
)

type wildBenchEntry struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Split          string `json:"split"`
	IsHardNegative bool   `json:"is_hard_negative"`
	IsNeedle       bool   `json:"is_needle"`
	Payload        string `json:"payload"`
}

func matchesClassDominantFeature(label string, p4 *secvec.PVec4x) bool {
	switch label {
	case secvec.ClassSQLi:
		return p4[secvec.DimPrimSQLDML] >= 0.45 || p4[secvec.DimPrimSQLFunc] >= 0.45 || p4[secvec.DimPrimTautology] >= 0.45
	case secvec.ClassXSS:
		return p4[secvec.DimPrimXSSTagDOM] >= 0.45 || p4[secvec.DimPrimXSSEventProto] >= 0.45 || p4[secvec.Dim2xSubXSSDOMSink] >= 0.45
	case secvec.ClassCMDi:
		return (p4[secvec.DimPrimCmdShellMeta] >= 0.45 || p4[secvec.DimPrimCmdBinOS] >= 0.45) && p4[secvec.DimPrimPathTraversal] < 0.50
	case secvec.ClassPathTraversal:
		return p4[secvec.DimPrimPathTraversal] >= 0.45 || p4[secvec.DimPrimSensitivePath] >= 0.55
	case secvec.ClassSSTI:
		return p4[secvec.Dim2xSubSSTIEngine] >= 0.45 || (p4[secvec.DimPrimTemplateExpr] >= 0.45 && p4[secvec.Dim2xSubJNDILookup] < 0.50)
	case secvec.ClassSSRF:
		return p4[secvec.DimPrimSSRFNetScheme] >= 0.70 && p4[secvec.DimPrimPathTraversal] == 0
	case secvec.ClassDeserialization:
		return p4[secvec.DimPrimDeserMagic] >= 0.50
	case secvec.ClassJNDI:
		return p4[secvec.Dim2xSubJNDILookup] >= 0.50
	case secvec.ClassXXE:
		return p4[secvec.DimPrimXXEEntity] >= 0.50
	case secvec.ClassCodeWebShell:
		return p4[secvec.DimPrimWebShellCode] >= 0.50 && p4[secvec.DimPrimTemplateExpr] < 0.50
	case secvec.ClassNoSQLiLDAPi:
		return p4[secvec.DimPrimNoSQLLDAP] >= 0.50
	case secvec.ClassCRLF:
		return p4[secvec.DimWeirdWhitespace] >= 0.80 && p4[secvec.Dim2xSubXSSBreakout] >= 0.50
	case secvec.ClassOpenRedirect:
		return p4[secvec.Dim2xSubXSSBreakout] >= 0.50 && p4[secvec.DimWeirdWhitespace] < 0.70
	case secvec.ClassAuthTamper:
		return p4[secvec.DimB64JWTLike] >= 0.75 && p4[secvec.Dim2xSubXSSBreakout] >= 0.50
	case secvec.ClassPromptInjection:
		return p4[secvec.DimPrimPromptInj] >= 0.50
	case secvec.ClassSuspiciousObfusc:
		return p4[secvec.Dim2xEvasionPackerObfusc] >= 0.50 || p4[secvec.Dim2xFormatProtoAnomaly] >= 0.50
	default:
		return true
	}
}

// datasetDisabled reports whether a path selector disables optional augmentation data.
func datasetDisabled(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "none", "off", "-":
		return true
	}
	return false
}

// loadWildTrainSamples loads only the "wild_train" split from -wild-data
// (examples/datasets/wild_github_benchmark.jsonl by default; leaving "wild_holdout" 100% untouched
// for zero-leak external evaluation), applies family-hygiene filtering on raw multi-tag
// wordlists/CVEs, and stride-balances per-class counts so all sub-genres are represented evenly.
func loadWildTrainSamples(p string) ([]secvec.Sample, int) {
	if datasetDisabled(p) {
		return nil, 0
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0
	}
	defer f.Close()

	byClass := make(map[string][]secvec.Sample)
	totalWildRecords := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec wildBenchEntry
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		totalWildRecords++
		if rec.Split != "wild_train" || rec.IsNeedle {
			continue
		}
		meta := secvec.LookupClassMeta(rec.Label)
		raw := strings.TrimSpace(rec.Payload)
		p4 := secvec.EmbedPayload4xString(rec.Payload)
		if meta.IsAttack {
			if len(raw) < 6 || p4[secvec.DimAlphaIdentPurity] >= 0.75 || p4[secvec.DimNumericPurity] >= 0.75 || p4[secvec.DimHashLike] >= 0.80 {
				continue
			}
			if p4[secvec.Dim2xSuppressSafeURI] > 0.4 || p4[secvec.Dim2xSuppressCleanStruct] > 0.4 {
				continue
			}
			hasTextCodeSupp := p4[secvec.Dim2xSuppressProse] > 0.4 ||
				p4[secvec.Dim2xSuppressMinifiedJS] > 0.4 ||
				p4[secvec.Dim2xSuppressSourceCode] > 0.4 ||
				p4[secvec.Dim2xSuppressArticleHTML] > 0.4
			if hasTextCodeSupp && p4[secvec.DimPrimPromptInj] < 0.4 {
				continue
			}
			if !matchesClassDominantFeature(rec.Label, &p4) {
				continue
			}
		} else {
			// Benign hygiene guard: never train Benign* prototypes on slices where multi-primitive attack confirmation fired!
			if p4[secvec.Dim2xMultiPrimConfirm] > 0.40 {
				continue
			}
			if p4[secvec.Dim2xSuppressCleanStruct] >= 0.96 && secvec.IsBenignRegexOrRulePayload(rec.Payload) {
				rec.Label = secvec.ClassBenignRegexRule
			} else if p4[secvec.Dim2xSuppressCleanStruct] >= 0.72 && p4[secvec.Dim2xSuppressCleanStruct] <= 0.78 &&
				p4[secvec.Dim2xSuppressProse] >= 0.60 && secvec.IsBenignConfigOrLogBlock(rec.Payload) {
				rec.Label = secvec.ClassBenignConfigLog
			}
		}
		byClass[rec.Label] = append(byClass[rec.Label], secvec.NewSampleSlice(rec.Label, p4[:], rec.IsHardNegative))
	}

	const maxWildPerClass = 85
	keys := make([]string, 0, len(byClass))
	for k := range byClass {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []secvec.Sample
	for _, cls := range keys {
		cands := byClass[cls]
		if len(cands) <= maxWildPerClass {
			out = append(out, cands...)
			continue
		}
		// Deterministic uniform stride across the class pool so every sub-genre (.min.js + source_code, MD + HTML, JSON + GraphQL) is sampled!
		for k := 0; k < maxWildPerClass; k++ {
			idx := (k * len(cands)) / maxWildPerClass
			out = append(out, cands[idx])
		}
	}
	return out, totalWildRecords
}

type externalOODTrainEntry struct {
	ID             string `json:"id"`
	Source         string `json:"source"`
	Label          string `json:"label"`
	IsHardNegative bool   `json:"is_hard_negative"`
	Payload        string `json:"payload"`
}

// loadExternalOODTrainSamples loads strictly deduplicated external OOD training samples from
// -ood-data (examples/datasets/external_ood_train.jsonl by default), applying the same hygiene
// filtering as wild_train and deterministic stride-capping at 90 samples per class.
func loadExternalOODTrainSamples(p string) ([]secvec.Sample, int) {
	if datasetDisabled(p) {
		return nil, 0
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0
	}
	defer f.Close()

	byClass := make(map[string][]secvec.Sample)
	totalOODRecords := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec externalOODTrainEntry
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		totalOODRecords++
		meta := secvec.LookupClassMeta(rec.Label)
		if meta.Name != rec.Label {
			continue
		}
		raw := strings.TrimSpace(rec.Payload)
		p4 := secvec.EmbedPayload4xString(rec.Payload)
		if meta.IsAttack {
			if len(raw) < 6 || p4[secvec.DimAlphaIdentPurity] >= 0.75 || p4[secvec.DimNumericPurity] >= 0.75 || p4[secvec.DimHashLike] >= 0.80 {
				continue
			}
			if rec.Label == secvec.ClassSSRF && (p4[secvec.Dim2xSubXSSBreakout] >= 0.45 || strings.Contains(raw, "@") || strings.Contains(strings.ToLower(raw), "redirect=")) {
				continue
			}
			if p4[secvec.Dim2xSuppressSafeURI] > 0.4 || p4[secvec.Dim2xSuppressCleanStruct] > 0.4 {
				continue
			}
			hasTextCodeSupp := p4[secvec.Dim2xSuppressProse] > 0.4 ||
				p4[secvec.Dim2xSuppressMinifiedJS] > 0.4 ||
				p4[secvec.Dim2xSuppressSourceCode] > 0.4 ||
				p4[secvec.Dim2xSuppressArticleHTML] > 0.4
			if hasTextCodeSupp && p4[secvec.DimPrimPromptInj] < 0.4 {
				continue
			}
			if !matchesClassDominantFeature(rec.Label, &p4) {
				continue
			}
		} else {
			if p4[secvec.Dim2xMultiPrimConfirm] > 0.40 || p4[secvec.DimPrimPromptInj] > 0 {
				continue
			}
			if p4[secvec.Dim2xSuppressCleanStruct] >= 0.96 && secvec.IsBenignRegexOrRulePayload(rec.Payload) {
				rec.Label = secvec.ClassBenignRegexRule
			} else if p4[secvec.Dim2xSuppressCleanStruct] >= 0.72 && p4[secvec.Dim2xSuppressCleanStruct] <= 0.78 &&
				p4[secvec.Dim2xSuppressProse] >= 0.60 && secvec.IsBenignConfigOrLogBlock(rec.Payload) {
				rec.Label = secvec.ClassBenignConfigLog
			}
			switch rec.Label {
			case secvec.ClassBenignRegexRule:
				if p4[secvec.Dim2xSuppressCleanStruct] < 0.90 || p4[secvec.DimEscapeDensity] < 0.65 {
					continue
				}
			case secvec.ClassBenignConfigLog:
				if p4[secvec.Dim2xSuppressCleanStruct] < 0.68 || p4[secvec.Dim2xSuppressProse] < 0.55 {
					continue
				}
			case secvec.ClassBenignURIPath:
				if !(p4[secvec.DimURIPathLike] >= 0.45 || p4[secvec.Dim2xSuppressSafeURI] >= 0.35) ||
					p4[secvec.DimNumericPurity] >= 0.45 || p4[secvec.DimAlphaIdentPurity] >= 0.55 || p4[secvec.DimHashLike] >= 0.60 {
					continue
				}
			case secvec.ClassBenignNaturalText:
				if len(raw) < 16 || !strings.Contains(raw, " ") ||
					p4[secvec.DimNumericPurity] >= 0.45 || p4[secvec.DimAlphaIdentPurity] >= 0.55 || p4[secvec.DimURIPathLike] >= 0.45 {
					continue
				}
			case secvec.ClassBenignCodeJS:
				if p4[secvec.Dim2xSuppressMinifiedJS] < 0.25 && p4[secvec.Dim2xSuppressSourceCode] < 0.25 {
					continue
				}
			case secvec.ClassBenignMarkupDoc:
				if p4[secvec.Dim2xSuppressArticleHTML] < 0.20 && p4[secvec.Dim2xSuppressProse] < 0.30 &&
					!strings.Contains(raw, "<") && !strings.Contains(raw, "#") {
					continue
				}
			}
		}
		byClass[rec.Label] = append(byClass[rec.Label], secvec.NewSampleSlice(rec.Label, p4[:], rec.IsHardNegative))
	}

	const maxOODPerClass = 90
	keys := make([]string, 0, len(byClass))
	for k := range byClass {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []secvec.Sample
	for _, cls := range keys {
		cands := byClass[cls]
		if len(cands) <= maxOODPerClass {
			out = append(out, cands...)
			continue
		}
		for k := 0; k < maxOODPerClass; k++ {
			idx := (k * len(cands)) / maxOODPerClass
			out = append(out, cands[idx])
		}
	}
	return out, totalOODRecords
}

// resolveDataPaths applies -data-dir defaults while letting -payload-data / -flow-data /
// -wire-data override individual datasets. An empty result means "use the embedded corpus".
func resolveDataPaths(dataDir, payloadData, flowData, wireData string) (string, string, string) {
	if dataDir == "" {
		return payloadData, flowData, wireData
	}
	if payloadData == "" {
		payloadData = filepath.Join(dataDir, "payload")
	}
	if flowData == "" {
		flowData = filepath.Join(dataDir, "flow")
	}
	if wireData == "" {
		wireData = filepath.Join(dataDir, "wire")
	}
	return payloadData, flowData, wireData
}

func loadPayload(path string, opts secvec.DatasetLoadOptions) (train, holdout []secvec.Sample) {
	var err error
	if path == "" {
		train, holdout, err = secvec.LoadPayloadDatasetFS(secvec.BuiltinDatasetFS(), "datasets/payload", opts)
	} else {
		train, holdout, err = secvec.LoadPayloadDataset(path, opts)
	}
	if err != nil {
		panic(fmt.Sprintf("load payload dataset: %v", err))
	}
	return train, holdout
}

func loadFlow(path string, opts secvec.DatasetLoadOptions) (reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold []secvec.Sample) {
	var err error
	if path == "" {
		reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold, err = secvec.LoadFlowDatasetFS(secvec.BuiltinDatasetFS(), "datasets/flow", opts)
	} else {
		reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold, err = secvec.LoadFlowDataset(path, opts)
	}
	if err != nil {
		panic(fmt.Sprintf("load flow dataset: %v", err))
	}
	return
}

func loadWire(path string, opts secvec.DatasetLoadOptions) (train, holdout []secvec.Sample) {
	var err error
	if path == "" {
		train, holdout, err = secvec.LoadWireDatasetFS(secvec.BuiltinDatasetFS(), "datasets/wire", opts)
	} else {
		train, holdout, err = secvec.LoadWireDataset(path, opts)
	}
	if err != nil {
		panic(fmt.Sprintf("load wire dataset: %v", err))
	}
	return
}

func main() {
	dataDir := flag.String("data-dir", "", "external dataset root containing payload/, flow/, and wire/ (empty = embedded default corpus)")
	payloadData := flag.String("payload-data", "", "payload *.jsonl file or directory (overrides -data-dir/payload)")
	flowData := flag.String("flow-data", "", "HTTP flow *.jsonl file or directory (overrides -data-dir/flow)")
	wireData := flag.String("wire-data", "", "transport wire *.jsonl file or directory (overrides -data-dir/wire)")
	wildData := flag.String("wild-data", filepath.Join("examples", "datasets", "wild_github_benchmark.jsonl"), "wild GitHub benchmark *.jsonl for wild_train augmentation (\"\" or \"none\" disables)")
	oodData := flag.String("ood-data", filepath.Join("examples", "datasets", "external_ood_train.jsonl"), "external OOD train *.jsonl augmentation (\"\" or \"none\" disables)")
	outDir := flag.String("out-dir", "assets", "model output directory")
	expand := flag.Bool("expand", true, "enable deterministic polymorphic payload expansion")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0755); err != nil {
		panic(err)
	}
	opts := secvec.DatasetLoadOptions{ExpandVariants: *expand, HoldoutModulo: 4}
	payloadPath, flowPath, wirePath := resolveDataPaths(*dataDir, *payloadData, *flowData, *wireData)
	if *dataDir != "" || payloadPath != "" || flowPath != "" || wirePath != "" {
		fmt.Printf("Dataset source: data-dir=%q payload=%q flow=%q wire=%q (expand=%v)\n",
			*dataDir, payloadPath, flowPath, wirePath, *expand)
	}

	// ==================== 1. Payload Benchmark: 64d vs 128d vs 256d + Downgrade ====================
	pTrain, pHold := loadPayload(payloadPath, opts)
	wildTrain, totalWildSuite := loadWildTrainSamples(*wildData)
	if len(wildTrain) > 0 {
		fmt.Printf("Augmented Payload Training Set with %d class-balanced wild GitHub/CRS/CVE samples (from %d wild benchmark records; wild_holdout strictly excluded)\n",
			len(wildTrain), totalWildSuite)
		pTrain = append(pTrain, wildTrain...)
	}
	oodTrain, totalOODSuite := loadExternalOODTrainSamples(*oodData)
	if len(oodTrain) > 0 {
		fmt.Printf("Augmented Payload Training Set with %d class-balanced external OOD train samples (from %d zero-overlap records)\n",
			len(oodTrain), totalOODSuite)
		pTrain = append(pTrain, oodTrain...)
	}
	reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold := loadFlow(flowPath, opts)
	wTrain, wHold := loadWire(wirePath, opts)
	grandTotal := len(pTrain) + len(pHold) + len(reqTrain) + len(reqHold) + len(respTrain) + len(respHold) + len(tfcTrain) + len(tfcHold) + len(wTrain) + len(wHold)
	fmt.Printf("Total Active Train+Holdout Suite: %d samples (+ %d Full Wild Benchmark) | Payload=%d (Train=%d, Holdout=%d, Zero Template Overlap)\n\n",
		grandTotal, totalWildSuite, len(pTrain)+len(pHold), len(pTrain), len(pHold))

	// 1a. Standalone 64d model
	cfg64 := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg64.InputDim = secvec.DimPVec
	cfg64.HiddenDim = 64
	cfg64.Epochs = 85
	m64, err := secvec.Train(pTrain, cfg64)
	if err != nil {
		panic(err)
	}
	rep64 := secvec.Evaluate(m64, pHold)
	fmt.Print(rep64.FormatTable("Holdout Eval · Standalone PVec (64d)"))

	// 1b. Matryoshka 128d model (embedded into assets/payload.svmodel)
	t0 := time.Now()
	cfg128 := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg128.InputDim = secvec.DimPVec2x
	cfg128.HiddenDim = 80
	cfg128.Epochs = 95
	cfg128.HardNegBoost = 3.2
	cfg128.MatryoshkaWeight = 0.32
	m128, err := secvec.Train(pTrain, cfg128)
	if err != nil {
		panic(err)
	}
	trainDur := time.Since(t0)
	rep128 := secvec.Evaluate(m128, pHold)
	fmt.Print(rep128.FormatTable("Holdout Eval · Matryoshka PVec2x (128d)"))

	// Verify m128.Downgrade(64) retention!
	m128Down64, err := m128.Downgrade(secvec.DimPVec)
	if err != nil {
		panic(err)
	}
	repDown64 := secvec.Evaluate(m128Down64, pHold)
	fmt.Print(repDown64.FormatTable("Holdout Eval · m128.Downgrade(64d) Retention"))

	// 1c. Full-Stack 256d PVec4x Payload model comparison (s.VecSlice already carries populated 256d PVec4x!)
	cfg256 := cfg128
	cfg256.InputDim = secvec.DimPVec4x
	cfg256.HiddenDim = 96
	m256, err := secvec.Train(pTrain, cfg256)
	if err != nil {
		panic(err)
	}
	rep256 := secvec.Evaluate(m256, pHold)
	fmt.Print(rep256.FormatTable("Holdout Eval · Full-Stack PVec4x (256d)"))

	// Enforce Playbook Section 5 quality gate before writing embedded payload.svmodel:
	// Main Holdout AllMacroF1 >= 0.98 & HardNegFPR < 0.005!
	if rep128.AllMacroF1 < 0.98 || rep128.HardNegFPR >= 0.005 {
		fmt.Printf("\n[QUALITY GATE FAILED] AllMacroF1=%.4f (want >=0.98), AttackMacroF1=%.4f, HardNegFPR=%.4f (want <0.005)\n",
			rep128.AllMacroF1, rep128.AttackMacroF1, rep128.HardNegFPR)
		for _, cm := range rep128.PerClass {
			if cm.F1 < 0.97 {
				fmt.Printf("  Sub-0.97 Class: %-22s F1=%.3f P=%.3f R=%.3f (TP=%d FP=%d FN=%d)\n",
					cm.Label, cm.F1, cm.Precision, cm.Recall, cm.TP, cm.FP, cm.FN)
			}
		}
		os.Exit(1)
	}

	pPath := filepath.Join(*outDir, "payload.svmodel")
	if err := m128.SaveFile(pPath); err != nil {
		panic(err)
	}
	fi, _ := os.Stat(pPath)
	fmt.Printf("-> Saved %s (%d bytes, trained in %v)\n\n", pPath, fi.Size(), trainDur)

	// ==================== 2. HTTP Flow Models (128d PVec2x) ====================
	fCfg := secvec.DefaultTrainConfig(secvec.SpaceFlow)
	fCfg.InputDim = secvec.DimPVec2x
	fCfg.HiddenDim = 64
	fCfg.Epochs = 80

	buildAndEval := func(filename, title string, tr, ho []secvec.Sample, cfg secvec.TrainConfig, minMacroF1 float64) {
		st := time.Now()
		m, err := secvec.Train(tr, cfg)
		if err != nil {
			panic(err)
		}
		rep := secvec.Evaluate(m, ho)
		fmt.Print(rep.FormatTable(title))
		if rep.AllMacroF1 < minMacroF1 || rep.BenignFPR > 0.02 {
			fmt.Printf("\n[FLOW/WIRE QUALITY GATE FAILED] %s AllMacroF1=%.4f (want >=%.2f), BenignFPR=%.4f\n",
				filename, rep.AllMacroF1, minMacroF1, rep.BenignFPR)
			os.Exit(1)
		}
		out := filepath.Join(*outDir, filename)
		if err := m.SaveFile(out); err != nil {
			panic(err)
		}
		stFi, _ := os.Stat(out)
		fmt.Printf("-> Saved %s (%d bytes, trained in %v)\n\n", out, stFi.Size(), time.Since(st))
	}

	buildAndEval("request.svmodel", "Holdout Eval · HTTP RequestClass (128d)", reqTrain, reqHold, fCfg, 0.94)
	buildAndEval("response.svmodel", "Holdout Eval · HTTP ResponseClass (128d)", respTrain, respHold, fCfg, 0.94)
	buildAndEval("traffic.svmodel", "Holdout Eval · HTTP TrafficClass (128d)", tfcTrain, tfcHold, fCfg, 0.94)

	// ==================== 3. Transport WireModel (256d PVec4x) ====================
	wCfg := secvec.DefaultTrainConfig(secvec.SpaceWire)
	wCfg.InputDim = secvec.DimPVec4x
	wCfg.HiddenDim = 64
	wCfg.Epochs = 80
	buildAndEval("wire.svmodel", "Holdout Eval · Transport WireClass (256d)", wTrain, wHold, wCfg, 0.95)
}
