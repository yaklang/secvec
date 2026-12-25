// Command secvec-gen trains the v3 Matryoshka CWE/ATT&CK payload model (128d),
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
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/secvec"
)

type wildBenchEntry struct {
	Source           string  `json:"source"`
	ID               string  `json:"id"`
	Label            string  `json:"label"`
	Split            string  `json:"split"`
	IsHardNegative   bool    `json:"is_hard_negative"`
	IsNeedle         bool    `json:"is_needle"`
	VerifiedZeroPrim bool    `json:"verified_zero_prim,omitempty"`
	JudgeCount       int     `json:"judge_count,omitempty"`
	Confidence       float64 `json:"confidence,omitempty"`
	Payload          string  `json:"payload"`
}

func matchesClassDominantFeature(label string, p4 *secvec.PVec4x) bool {
	switch label {
	case secvec.ClassSQLi:
		return p4[secvec.DimPrimSQLDML] >= 0.45 || p4[secvec.DimPrimSQLFunc] >= 0.45 || p4[secvec.DimPrimTautology] >= 0.45 ||
			p4[secvec.Dim2xSubSQLiUnionStack] >= 0.45 || p4[secvec.Dim2xSubSQLiTimeError] >= 0.45
	case secvec.ClassXSS:
		return p4[secvec.DimPrimXSSTagDOM] >= 0.45 || p4[secvec.DimPrimXSSEventProto] >= 0.45 || p4[secvec.Dim2xSubXSSDOMSink] >= 0.45
	case secvec.ClassCMDi:
		return p4[secvec.DimPrimCmdShellMeta] >= 0.45 || p4[secvec.Dim2xSubCMDiUnix] >= 0.45 || p4[secvec.Dim2xSubCMDiWinPS] >= 0.45 ||
			(p4[secvec.DimPrimCmdBinOS] >= 0.45 && p4[secvec.DimPrimPathTraversal] < 0.50)
	case secvec.ClassPathTraversal:
		return p4[secvec.DimPrimPathTraversal] >= 0.45 || p4[secvec.DimPrimSensitivePath] >= 0.55 || p4[secvec.DimEvasionUnicodeSplit] >= 0.45
	case secvec.ClassSSTI:
		return p4[secvec.Dim2xSubSSTIEngine] >= 0.45 || (p4[secvec.DimPrimTemplateExpr] >= 0.45 && p4[secvec.Dim2xSubJNDILookup] < 0.50)
	case secvec.ClassSSRF:
		return (p4[secvec.DimPrimSSRFNetScheme] >= 0.55 || p4[secvec.Dim2xSubURLAuthorityRisk] >= 0.55) && p4[secvec.DimPrimPathTraversal] == 0 && p4[secvec.Dim2xSubOpenRedirect] < 0.50
	case secvec.ClassDeserialization:
		return p4[secvec.DimPrimDeserMagic] >= 0.50
	case secvec.ClassJNDI:
		return p4[secvec.Dim2xSubJNDILookup] >= 0.50
	case secvec.ClassXXE:
		return p4[secvec.DimPrimXXEEntity] >= 0.50
	case secvec.ClassCodeWebShell:
		return p4[secvec.DimPrimWebShellCode] >= 0.45 && p4[secvec.DimPrimTemplateExpr] < 0.50
	case secvec.ClassNoSQLiLDAPi:
		return p4[secvec.DimPrimNoSQLLDAP] >= 0.45
	case secvec.ClassCRLF:
		return p4[secvec.Dim2xSubCRLFHeaderSplit] >= 0.45
	case secvec.ClassOpenRedirect:
		return p4[secvec.Dim2xSubOpenRedirect] >= 0.45 && p4[secvec.Dim2xSubCRLFHeaderSplit] < 0.50 && p4[secvec.Dim2xSubURLAuthorityRisk] < 0.75
	case secvec.ClassAuthTamper:
		return p4[secvec.Dim2xSubAuthJWTTamper] >= 0.45
	case secvec.ClassPromptInjection:
		return p4[secvec.DimPrimPromptInj] >= 0.35
	case secvec.ClassReconScanner:
		return p4[secvec.DimReconScannerSignal] >= 0.45 && p4[secvec.DimPrimPathTraversal] < 0.50 && p4[secvec.DimPrimSSRFNetScheme] < 0.70
	case secvec.ClassSuspiciousObfusc:
		return p4[secvec.Dim2xEvasionPackerObfusc] >= 0.45 || p4[secvec.Dim2xFormatProtoAnomaly] >= 0.45 ||
			p4[secvec.DimEvasionUnicodeSplit] >= 0.45 || p4[secvec.DimNestedEncodeDepth] >= 0.55
	default:
		return true
	}
}

// loadWildTrainSamples loads only the "wild_train" split from examples/datasets/wild_github_benchmark.jsonl
// (reserving "wild_holdout" for evaluation), filters noisy family labels, and
// samples by recorded source within each class budget.
func loadWildTrainSamples() ([]secvec.Sample, int) {
	p := filepath.Join("examples", "datasets", "wild_github_benchmark.jsonl")
	f, err := os.Open(p)
	if err != nil {
		return nil, 0
	}
	defer f.Close()

	byClass := make(map[string][]secvec.Sample)
	var lexHardNegs []secvec.Sample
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
		weight := float32(1)
		meta := secvec.LookupClassMeta(rec.Label)
		raw := strings.TrimSpace(rec.Payload)
		p4 := secvec.EmbedPayload4xString(rec.Payload)
		if meta.IsAttack {
			if len(raw) < 6 || p4[secvec.DimAlphaIdentPurity] >= 0.75 || p4[secvec.DimNumericPurity] >= 0.75 || p4[secvec.DimHashLike] >= 0.80 {
				continue
			}
			if rec.Label == secvec.ClassPathTraversal && p4[secvec.DimPrimCmdShellMeta] >= 0.45 &&
				(p4[secvec.Dim2xSubCMDiUnix] >= 0.35 || p4[secvec.Dim2xSubCMDiWinPS] >= 0.35) {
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
				switch {
				case isVerifiedZeroPrimFields(rec.VerifiedZeroPrim, rec.JudgeCount, rec.Confidence):
					weight = 0.75
				case strings.TrimSpace(rec.Source) != "":
					weight = 0.25
				default:
					continue
				}
			}
		} else {
			// Benign hygiene guard: never train Benign* prototypes/MLP/trees on slices where multi-primitive attack confirmation fired;
			// retain whole-document raw bytes strictly as LexicalOnly hard negatives for the lexical head!
			if p4[secvec.Dim2xMultiPrimConfirm] > 0.40 {
				sample := sourceSample(rec.Label, p4[:], true, "lex_hn:"+rec.Source)
				sample.Weight = 2.0
				sample.RawPayload = []byte(rec.Payload)
				sample.LexicalOnly = true
				lexHardNegs = append(lexHardNegs, sample)
				continue
			}
			if p4[secvec.Dim2xSuppressCleanStruct] >= 0.96 && secvec.IsBenignRegexOrRulePayload(rec.Payload) {
				rec.Label = secvec.ClassBenignRegexRule
			} else if p4[secvec.Dim2xSuppressCleanStruct] >= 0.72 && p4[secvec.Dim2xSuppressCleanStruct] <= 0.78 &&
				p4[secvec.Dim2xSuppressProse] >= 0.60 && secvec.IsBenignConfigOrLogBlock(rec.Payload) {
				rec.Label = secvec.ClassBenignConfigLog
			}
		}
		sample := sourceSample(rec.Label, p4[:], rec.IsHardNegative, rec.Source)
		sample.Weight = weight
		sample.RawPayload = []byte(rec.Payload)
		byClass[rec.Label] = append(byClass[rec.Label], sample)
	}

	const maxWildPerClass = 360
	return append(capTrainingClasses(byClass, maxWildPerClass), lexHardNegs...), totalWildRecords
}

type externalOODTrainEntry struct {
	IsNeedle         bool    `json:"is_needle"`
	Split            string  `json:"split"`
	ID               string  `json:"id"`
	Source           string  `json:"source"`
	Label            string  `json:"label"`
	IsHardNegative   bool    `json:"is_hard_negative"`
	VerifiedZeroPrim bool    `json:"verified_zero_prim,omitempty"`
	JudgeCount       int     `json:"judge_count,omitempty"`
	Confidence       float64 `json:"confidence,omitempty"`
	Payload          string  `json:"payload"`
}

// isVerifiedZeroPrimEvasion reports whether an attack sample carries independent multi-judge
// (or explicitly verified) consensus sufficient to bypass matchesClassDominantFeature's
// white-box echo-chamber filter while still respecting scalar/benign-suppressor anti-poisoning guards.
func isVerifiedZeroPrimFields(verified bool, judges int, conf float64) bool {
	if verified {
		return conf == 0 || conf >= 0.92
	}
	return judges >= 2 && conf >= 0.95
}

func isVerifiedZeroPrimEvasion(rec *externalOODTrainEntry) bool {
	if rec == nil {
		return false
	}
	return isVerifiedZeroPrimFields(rec.VerifiedZeroPrim, rec.JudgeCount, rec.Confidence)
}

// loadExternalOODTrainSamples loads strictly deduplicated external OOD training samples from
// examples/datasets/external_ood_train.jsonl, applying the same hygiene filtering as wild_train
// and deterministic stride-capping at 800 samples per class.
func loadExternalOODTrainSamples() ([]secvec.Sample, int) {
	p := filepath.Join("examples", "datasets", "external_ood_train.jsonl")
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
		if rec.IsNeedle || !isTrainingSplit(rec.Split) {
			continue
		}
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
			if rec.Label == secvec.ClassPathTraversal && p4[secvec.DimPrimCmdShellMeta] >= 0.45 &&
				(p4[secvec.Dim2xSubCMDiUnix] >= 0.35 || p4[secvec.Dim2xSubCMDiWinPS] >= 0.35) {
				continue
			}
			if rec.Label == secvec.ClassSSRF && (p4[secvec.Dim2xSubOpenRedirect] >= 0.45 || strings.Contains(raw, "@") || strings.Contains(strings.ToLower(raw), "redirect=")) {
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
			if !matchesClassDominantFeature(rec.Label, &p4) && !isVerifiedZeroPrimFields(rec.VerifiedZeroPrim, rec.JudgeCount, rec.Confidence) {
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
		sample := sourceSample(rec.Label, p4[:], rec.IsHardNegative, rec.Source)
		sample.RawPayload = []byte(rec.Payload)
		byClass[rec.Label] = append(byClass[rec.Label], sample)
	}

	const maxOODPerClass = 800
	return capTrainingClasses(byClass, maxOODPerClass), totalOODRecords
}

// loadExtraCorpusParallel reads a supplementary training JSONL corpus (e.g. ~200K HuggingFace + crawler + recon samples),
// embeds all rows across runtime.NumCPU() workers using 128d PVec2x, applies strict anti-poisoning hygiene rules,
// and caps per-class volume deterministically.
func loadExtraCorpusParallel(path string, maxPerClass int) ([]secvec.Sample, int, int, error) {
	var rawRecs []externalOODTrainEntry
	err := scanCorpus(path, func(rec externalOODTrainEntry) error {
		if !rec.IsNeedle && isTrainingSplit(rec.Split) && rec.Label != "" && rec.Payload != "" {
			rawRecs = append(rawRecs, rec)
		}
		return nil
	})
	if err != nil {
		return nil, 0, 0, err
	}
	totalRaw := len(rawRecs)
	if totalRaw == 0 {
		return nil, 0, 0, fmt.Errorf("%s: no training records", path)
	}

	nWorkers := runtime.NumCPU()
	if nWorkers < 1 {
		nWorkers = 1
	}
	if nWorkers > 8 {
		nWorkers = 8
	}
	workerBins := make([]map[string][]secvec.Sample, nWorkers)
	var wg sync.WaitGroup
	wg.Add(nWorkers)
	for w := 0; w < nWorkers; w++ {
		s0 := (w * totalRaw) / nWorkers
		s1 := ((w + 1) * totalRaw) / nWorkers
		workerBins[w] = make(map[string][]secvec.Sample, 32)
		go func(wi, start, end int) {
			defer wg.Done()
			bin := workerBins[wi]
			var p4 secvec.PVec4x
			for i := start; i < end; i++ {
				rec := &rawRecs[i]
				meta := secvec.LookupClassMeta(rec.Label)
				if meta.Name != rec.Label {
					continue
				}
				raw := strings.TrimSpace(rec.Payload)
				if len(raw) == 0 {
					continue
				}
				p2 := secvec.EmbedPayload2xString(rec.Payload)
				copy(p4[:secvec.DimPVec2x], p2[:])

				label := rec.Label
				if meta.IsAttack {
					if len(raw) < 4 || p2[secvec.DimAlphaIdentPurity] >= 0.85 || p2[secvec.DimNumericPurity] >= 0.85 || p2[secvec.DimHashLike] >= 0.85 || p2[secvec.DimCrawlerBotSignal] >= 0.75 {
						continue
					}
					confirmedSmuggleEscape := p2[secvec.Dim2xMultiPrimConfirm] >= 0.35 || secvec.ComputeEscapeEnergy2x(p2[:]) >= 0.55
					if !confirmedSmuggleEscape {
						if p2[secvec.Dim2xSuppressSafeURI] > 0.45 || p2[secvec.Dim2xSuppressCleanStruct] > 0.45 {
							continue
						}
						hasTextCodeSupp := p2[secvec.Dim2xSuppressProse] > 0.45 ||
							p2[secvec.Dim2xSuppressMinifiedJS] > 0.45 ||
							p2[secvec.Dim2xSuppressSourceCode] > 0.45 ||
							p2[secvec.Dim2xSuppressArticleHTML] > 0.45
						if hasTextCodeSupp && p2[secvec.DimPrimPromptInj] < 0.40 && label != secvec.ClassCodeWebShell {
							continue
						}
					}
					if label == secvec.ClassSSRF && strings.Contains(raw, "@") && p2[secvec.DimPrimSSRFNetScheme] < 0.85 {
						continue
					}
					if !matchesClassDominantFeature(label, &p4) && !isVerifiedZeroPrimEvasion(rec) {
						continue
					}
				} else {
					// Strict anti-poisoning hygiene for Benign/Crawler samples:
					// never teach benign classes on payloads with confirmed multi-primitive exploits or high-certainty RCE/XXE/JNDI!
					if p2[secvec.Dim2xMultiPrimConfirm] > 0.40 ||
						p2[secvec.DimPrimPromptInj] >= 0.45 ||
						p2[secvec.DimPrimWebShellCode] >= 0.65 ||
						p2[secvec.DimPrimDeserMagic] >= 0.55 ||
						p2[secvec.Dim2xSubJNDILookup] >= 0.55 ||
						p2[secvec.DimPrimXXEEntity] >= 0.55 {
						continue
					}
					// Stage-1/Stage-2 contract: un-suppressed isolated primitives (e.g. SQL functions length(name),
					// PromQL rate(x[1h]), Recon literals) must remain Stage-1 primitive hits for payload_context_v2
					// & structuredLiteral to resolve cleanly.
					{
						var maxPrim, maxSupp float32
						for d := secvec.DimPrimSQLDML; d <= secvec.DimPrimPromptInj; d++ {
							if p2[d] > maxPrim {
								maxPrim = p2[d]
							}
						}
						if p2[secvec.DimReconScannerSignal] > maxPrim {
							maxPrim = p2[secvec.DimReconScannerSignal]
						}
						if p2[secvec.Dim2xFormatProtoAnomaly] > maxPrim {
							maxPrim = p2[secvec.Dim2xFormatProtoAnomaly]
						}
						for d := secvec.Dim2xSuppressProse; d <= secvec.Dim2xSuppressCleanStruct; d++ {
							if p2[d] > maxSupp {
								maxSupp = p2[d]
							}
						}
						if label != secvec.ClassBenignCrawlerBot && maxPrim >= 0.25 && maxSupp < 0.40 {
							continue
						}
					}
					switch label {
					case secvec.ClassBenignCrawlerBot:
						if p2[secvec.DimCrawlerBotSignal] < 0.40 {
							continue
						}
					case secvec.ClassBenignConfigLog:
						if p2[secvec.DimBenignConfigSysSignal] < 0.40 &&
							!(p2[secvec.Dim2xSuppressCleanStruct] >= 0.65 && p2[secvec.Dim2xSuppressProse] >= 0.45) {
							continue
						}
					case secvec.ClassBenignRegexRule:
						if p2[secvec.Dim2xSuppressCleanStruct] < 0.90 && !secvec.IsBenignRegexOrRulePayload(rec.Payload) {
							continue
						}
					case secvec.ClassBenignStructured:
						if (p2[secvec.DimStructuredLike] < 0.30 && p2[secvec.Dim2xSuppressCleanStruct] < 0.35 && !strings.ContainsAny(raw, "{[=:&;")) ||
							p2[secvec.DimAlphaIdentPurity] >= 0.50 || p2[secvec.DimNumericPurity] >= 0.50 || p2[secvec.DimHashLike] >= 0.65 ||
							(p2[secvec.DimURIPathLike] >= 0.45 && !strings.ContainsAny(raw, "=&{")) ||
							(p2[secvec.DimNaturalTextLike] >= 0.45 && p2[secvec.DimStructuredLike] < 0.30) {
							continue
						}
					case secvec.ClassBenignURIPath:
						if !(p2[secvec.DimURIPathLike] >= 0.45 || p2[secvec.Dim2xSuppressSafeURI] >= 0.35) ||
							p2[secvec.DimNumericPurity] >= 0.45 || p2[secvec.DimAlphaIdentPurity] >= 0.55 || p2[secvec.DimHashLike] >= 0.60 {
							continue
						}
					case secvec.ClassBenignNaturalText:
						if len(raw) < 16 || !strings.Contains(raw, " ") ||
							p2[secvec.DimNumericPurity] >= 0.45 || p2[secvec.DimAlphaIdentPurity] >= 0.55 ||
							p2[secvec.DimURIPathLike] >= 0.45 || p2[secvec.DimStructuredLike] >= 0.40 {
							continue
						}
					case secvec.ClassBenignCodeJS:
						if p2[secvec.Dim2xSuppressMinifiedJS] < 0.25 && p2[secvec.Dim2xSuppressSourceCode] < 0.25 {
							continue
						}
					case secvec.ClassBenignMarkupDoc:
						if p2[secvec.Dim2xSuppressArticleHTML] < 0.20 && p2[secvec.Dim2xSuppressProse] < 0.30 &&
							!strings.Contains(raw, "<") && !strings.Contains(raw, "#") {
							continue
						}
					default:
						// Reject unlabeled high-confidence exploit leakage lacking any benign suppressor
						var maxPrim, maxSupp float32
						for d := secvec.DimPrimSQLDML; d <= secvec.DimPrimPromptInj; d++ {
							if p2[d] > maxPrim {
								maxPrim = p2[d]
							}
						}
						if p2[secvec.DimReconScannerSignal] > maxPrim {
							maxPrim = p2[secvec.DimReconScannerSignal]
						}
						if p2[secvec.Dim2xFormatProtoAnomaly] > maxPrim {
							maxPrim = p2[secvec.Dim2xFormatProtoAnomaly]
						}
						for d := secvec.Dim2xSuppressProse; d <= secvec.Dim2xSuppressCleanStruct; d++ {
							if p2[d] > maxSupp {
								maxSupp = p2[d]
							}
						}
						if maxPrim >= 0.25 && maxSupp < 0.40 {
							continue
						}
					}
				}
				sample := sourceSample(label, p2[:], rec.IsHardNegative, rec.Source)
				if !strings.HasPrefix(rec.Source, "synth_v042:") {
					sample.RawPayload = []byte(rec.Payload)
				} else {
					sample.Weight = 0.65
				}
				bin[label] = append(bin[label], sample)
			}
		}(w, s0, s1)
	}
	wg.Wait()

	byClass := make(map[string][]secvec.Sample, 32)
	keptBeforeCap := 0
	for w := 0; w < nWorkers; w++ {
		for cls, list := range workerBins[w] {
			byClass[cls] = append(byClass[cls], list...)
			keptBeforeCap += len(list)
		}
	}

	if keptBeforeCap == 0 {
		return nil, totalRaw, 0, fmt.Errorf("%s: no eligible samples after training filters", path)
	}
	return capTrainingClasses(byClass, maxPerClass), totalRaw, keptBeforeCap, nil
}

type externalFlowEntry struct {
	ID         string  `json:"id"`
	RouteGroup string  `json:"route_group"`
	Split      string  `json:"split"`
	RawReq     string  `json:"raw_req"`
	RawResp    string  `json:"raw_resp"`
	LatencyMs  float64 `json:"latency_ms"`
	ReqClass   string  `json:"req_class"`
	RespClass  string  `json:"resp_class"`
	TfcClass   string  `json:"tfc_class"`
	IsHardNeg  bool    `json:"is_hard_negative"`
}

func loadFlowCorpusParallel(path string) (reqTr, reqHo, respTr, respHo, tfcTr, tfcCal, tfcHo []secvec.Sample, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, nil, err
	}
	defer f.Close()

	var rows []externalFlowEntry
	routeSplits := make(map[string]string, 512)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		b := strings.TrimSpace(sc.Text())
		if b == "" {
			continue
		}
		var rec externalFlowEntry
		if uErr := json.Unmarshal([]byte(b), &rec); uErr != nil {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("%s:%d: %w", path, lineNo, uErr)
		}
		isCal := rec.Split == "calibration"
		switch rec.Split {
		case "calibration":
			rec.Split = "train"
		case "validation":
			rec.Split = "holdout"
		}
		if rec.Split != "train" && rec.Split != "holdout" {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("%s:%d: invalid split %q", path, lineNo, rec.Split)
		}
		if rec.RouteGroup == "" || rec.RawReq == "" {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("%s:%d: missing route_group or raw_req", path, lineNo)
		}
		if isCal {
			rec.Split = "calibration"
		}
		if prev, exists := routeSplits[rec.RouteGroup]; exists && prev != rec.Split {
			return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("%s:%d: route_group %q leaks across %s and %s", path, lineNo, rec.RouteGroup, prev, rec.Split)
		}
		routeSplits[rec.RouteGroup] = rec.Split
		rows = append(rows, rec)
	}
	if scErr := sc.Err(); scErr != nil {
		return nil, nil, nil, nil, nil, nil, nil, scErr
	}
	if len(rows) == 0 {
		return nil, nil, nil, nil, nil, nil, nil, fmt.Errorf("%s: empty flow corpus", path)
	}

	nWorkers := runtime.NumCPU()
	if nWorkers < 1 {
		nWorkers = 1
	}
	if nWorkers > 8 {
		nWorkers = 8
	}
	type flowChunk struct {
		reqTr, reqHo, respTr, respHo, tfcTr, tfcCal, tfcHo []secvec.Sample
	}
	chunks := make([]flowChunk, nWorkers)
	var wg sync.WaitGroup
	wg.Add(nWorkers)
	for w := 0; w < nWorkers; w++ {
		s0 := (w * len(rows)) / nWorkers
		s1 := ((w + 1) * len(rows)) / nWorkers
		go func(wi, start, end int) {
			defer wg.Done()
			var ch flowChunk
			for i := start; i < end; i++ {
				r := &rows[i]
				reqBytes := []byte(r.RawReq)
				respBytes := []byte(r.RawResp)
				vFull := secvec.EmbedHTTP2x(reqBytes, respBytes, secvec.FlowMeta{LatencyMs: r.LatencyMs})
				if r.TfcClass == secvec.TfcExploitBlocked && vFull[secvec.Dim2xHTTPMaxParamAtk] < 0.45 {
					continue
				}
				vReqOnly := secvec.EmbedRequest2x(reqBytes)

				sReq1 := secvec.NewSampleSlice(r.ReqClass, vFull[:], r.IsHardNeg)
				sReq1.GroupKey = r.RouteGroup
				sReq1.Weight = 0.35
				sReq2 := secvec.NewSampleSlice(r.ReqClass, vReqOnly[:], r.IsHardNeg)
				sReq2.GroupKey = r.RouteGroup
				sReq2.Weight = 0.35
				sResp := secvec.NewSampleSlice(r.RespClass, vFull[:], r.IsHardNeg)
				sResp.GroupKey = r.RouteGroup
				sResp.Weight = 0.35
				sTfc := secvec.NewSampleSlice(r.TfcClass, vFull[:], r.IsHardNeg)
				sTfc.GroupKey = r.RouteGroup
				sTfc.Weight = 0.35

				if r.Split == "holdout" {
					ch.reqHo = append(ch.reqHo, sReq1, sReq2)
					ch.respHo = append(ch.respHo, sResp)
					ch.tfcHo = append(ch.tfcHo, sTfc)
				} else if r.Split == "calibration" {
					ch.tfcCal = append(ch.tfcCal, sTfc)
				} else {
					ch.reqTr = append(ch.reqTr, sReq1, sReq2)
					ch.respTr = append(ch.respTr, sResp)
					ch.tfcTr = append(ch.tfcTr, sTfc)
				}
			}
			chunks[wi] = ch
		}(w, s0, s1)
	}
	wg.Wait()

	reqByCls := make(map[string][]secvec.Sample, 12)
	respByCls := make(map[string][]secvec.Sample, 12)
	tfcByCls := make(map[string][]secvec.Sample, 12)
	for w := 0; w < nWorkers; w++ {
		for _, s := range chunks[w].reqTr {
			s.Weight = 1.0
			reqByCls[s.Label] = append(reqByCls[s.Label], s)
		}
		for _, s := range chunks[w].respTr {
			s.Weight = 1.0
			respByCls[s.Label] = append(respByCls[s.Label], s)
		}
		for _, s := range chunks[w].tfcTr {
			s.Weight = 1.0
			tfcByCls[s.Label] = append(tfcByCls[s.Label], s)
		}
		tfcCal = append(tfcCal, chunks[w].tfcCal...)
		reqHo = append(reqHo, chunks[w].reqHo...)
		respHo = append(respHo, chunks[w].respHo...)
		tfcHo = append(tfcHo, chunks[w].tfcHo...)
	}
	reqTr = capTrainingClasses(reqByCls, 20000)
	respTr = capTrainingClasses(respByCls, 20000)
	tfcTr = capTrainingClasses(tfcByCls, 20000)
	return reqTr, reqHo, respTr, respHo, tfcTr, tfcCal, tfcHo, nil
}

type externalWireEntry struct {
	ID           string           `json:"id"`
	SessionGroup string           `json:"session_group"`
	Split        string           `json:"split"`
	WireClass    string           `json:"wire_class"`
	RawReq       string           `json:"raw_req,omitempty"`
	RawResp      string           `json:"raw_resp,omitempty"`
	LatencyMs    float64          `json:"latency_ms,omitempty"`
	IsHardNeg    bool             `json:"is_hard_negative,omitempty"`
	Wire         secvec.WireInput `json:"wire"`
}

func loadWireCorpusParallel(path string) (wTr, wHo []secvec.Sample, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var rows []externalWireEntry
	sessionSplits := make(map[string]string, 512)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		b := strings.TrimSpace(sc.Text())
		if b == "" {
			continue
		}
		var rec externalWireEntry
		if uErr := json.Unmarshal([]byte(b), &rec); uErr != nil {
			return nil, nil, fmt.Errorf("%s:%d: %w", path, lineNo, uErr)
		}
		switch rec.Split {
		case "calibration":
			rec.Split = "train"
		case "validation":
			rec.Split = "holdout"
		}
		if rec.Split != "train" && rec.Split != "holdout" {
			return nil, nil, fmt.Errorf("%s:%d: invalid split %q", path, lineNo, rec.Split)
		}
		if rec.SessionGroup == "" || rec.WireClass == "" {
			return nil, nil, fmt.Errorf("%s:%d: missing session_group or wire_class", path, lineNo)
		}
		if secvec.LookupClassMeta(rec.WireClass).Name != rec.WireClass {
			return nil, nil, fmt.Errorf("%s:%d: unknown wire_class %q", path, lineNo, rec.WireClass)
		}
		if prev, exists := sessionSplits[rec.SessionGroup]; exists && prev != rec.Split {
			return nil, nil, fmt.Errorf("%s:%d: session_group %q leaks across %s and %s", path, lineNo, rec.SessionGroup, prev, rec.Split)
		}
		sessionSplits[rec.SessionGroup] = rec.Split
		rows = append(rows, rec)
	}
	if scErr := sc.Err(); scErr != nil {
		return nil, nil, scErr
	}
	if len(rows) == 0 {
		return nil, nil, fmt.Errorf("%s: empty wire corpus", path)
	}

	nWorkers := runtime.NumCPU()
	if nWorkers < 1 {
		nWorkers = 1
	}
	if nWorkers > 8 {
		nWorkers = 8
	}
	type wireChunk struct {
		tr, ho []secvec.Sample
	}
	chunks := make([]wireChunk, nWorkers)
	var wg sync.WaitGroup
	wg.Add(nWorkers)
	for w := 0; w < nWorkers; w++ {
		s0 := (w * len(rows)) / nWorkers
		s1 := ((w + 1) * len(rows)) / nWorkers
		go func(wi, start, end int) {
			defer wg.Done()
			var ch wireChunk
			for i := start; i < end; i++ {
				r := &rows[i]
				lat := r.LatencyMs
				if lat <= 0 {
					lat = 25.0
				}
				wiCopy := r.Wire
				v4 := secvec.EmbedWire4x([]byte(r.RawReq), []byte(r.RawResp), secvec.FlowMeta{LatencyMs: lat}, &wiCopy)
				hn := r.IsHardNeg || !secvec.LookupClassMeta(r.WireClass).IsAttack
				sm := secvec.NewSampleSlice(r.WireClass, v4[:], hn)
				sm.GroupKey = r.SessionGroup
				if r.Split == "holdout" {
					ch.ho = append(ch.ho, sm)
				} else {
					ch.tr = append(ch.tr, sm)
				}
			}
			chunks[wi] = ch
		}(w, s0, s1)
	}
	wg.Wait()
	for w := 0; w < nWorkers; w++ {
		wTr = append(wTr, chunks[w].tr...)
		wHo = append(wHo, chunks[w].ho...)
	}
	return wTr, wHo, nil
}

func runTenantCalibrateOnly(baseModelPath, corpusPath, sitePrefix string, siteShare float64, npCal bool, outDir string) {
	var base *secvec.Model
	var err error
	if baseModelPath != "" {
		base, err = secvec.LoadModel(baseModelPath)
	} else {
		base, err = secvec.DefaultPayloadModel()
	}
	if err != nil {
		panic(fmt.Errorf("load base model: %w", err))
	}
	if corpusPath == "" {
		panic("tenant -calibrate-only mode requires -reviewed-corpus <tenant_calibration.jsonl>")
	}
	var calSamples []secvec.Sample
	err = scanCorpus(corpusPath, func(row externalOODTrainEntry) error {
		if row.IsNeedle || row.Payload == "" || row.Label == "" {
			return nil
		}
		if row.Split != "" && row.Split != "calibration" && row.Split != "train" {
			return nil
		}
		if secvec.LookupClassMeta(row.Label).Name == "" {
			return fmt.Errorf("unknown calibration label %q", row.Label)
		}
		v := secvec.EmbedPayload2xString(row.Payload)
		sm := secvec.NewSampleSlice(row.Label, v[:], row.IsHardNegative)
		sm.GroupKey = row.Source
		sm.RawPayload = []byte(row.Payload)
		calSamples = append(calSamples, sm)
		return nil
	})
	if err != nil {
		panic(err)
	}
	t0 := time.Now()
	tuned, rep, err := base.CalibrateTenant(calSamples, secvec.TenantCalibrateConfig{
		SiteGroupPrefix:  sitePrefix,
		SiteShare:        float32(siteShare),
		RunNeymanPearson: npCal,
	})
	if err != nil {
		panic(err)
	}
	outPath := filepath.Join(outDir, "payload.svmodel")
	if err := tuned.SaveFile(outPath); err != nil {
		panic(err)
	}
	fmt.Printf("Zero-Retrain Tenant Calibration completed in %v (%d total / %d site samples): temp %.2f->%.2f | BenignFP %d->%d | HardNegFP %d->%d | ExactTP %d->%d -> %s\n",
		time.Since(t0).Round(time.Millisecond), rep.TotalSamples, rep.TenantSamples,
		rep.OldTemperature, rep.NewTemperature,
		rep.BaselineBenignFP, rep.CalibratedBenignFP,
		rep.BaselineHardNegFP, rep.CalibratedHardNegFP,
		rep.BaselineExactTP, rep.CalibratedExactTP, outPath)
}

func buildLiveSoakMorphologyGuards() []secvec.Sample {
	var out []secvec.Sample
	add := func(label, payload string, hardNeg bool) {
		s := secvec.NewPayloadSample2x(label, payload, hardNeg)
		s.GroupKey = "synthetic:live_soak_morphology"
		out = append(out, s)
	}
	// 1. Single-identifier Mustache/Handlebars placeholders vs executable SSTI expressions
	for _, tok := range []string{
		"name", "user", "account", "label", "field", "value", "status", "created",
		"order", "item", "items", "entries", "records", "summary", "header", "footer",
		"token", "guid", "guidv4", "idv4", "count", "total", "author", "subject",
		"body", "phone", "address", "company", "code", "key", "slug", " index",
	} {
		add(secvec.ClassBenignMarkupDoc, "{{ "+tok+" }}", true)
		add(secvec.ClassBenignMarkupDoc, "{{"+tok+"}}", true)
	}
	add(secvec.ClassBenignMarkupDoc, "Notice: ticket {{ subject }} for {{ author }} updated at {{ created }}.", true)
	for _, atk := range []string{
		"{{7*7}}", "{{ 7*7 }}", `{{ exec "whoami" }}`, `{{env "SECRET_KEY"}}`, `{{include "/etc/passwd"}}`,
		"{{config.items()}}", "{{self.__init__.__globals__}}",
	} {
		add(secvec.ClassSSTI, atk, false)
	}

	// 2. WCP benign analytics cookies, CSS viewport media queries, timestamped cookie values & dot-kebab event IDs
	for i := 0; i < 14; i++ {
		ts := 1728100000 + i*31337
		add(secvec.ClassBenignStructured,
			fmt.Sprintf("s_pers=%%20s_vnum%%3D%d%%2526vn%%253D%d%%7C%d%%3B%%20s_invisit%%3Dtrue%%7C%d%%3B%%20s_nr%%3D%d-New%%7C%d%%3B",
				ts+900000, (i%4)+1, ts+900000, ts, ts-500, ts+31536000), true)
		lo, hi := 640+i*64, 1024+i*96
		add(secvec.ClassBenignStructured, fmt.Sprintf("(min-width: %dpx) and (max-width: %dpx)", lo, hi), true)
		add(secvec.ClassBenignStructured, fmt.Sprintf("(min-width%%3A%%20%dpx)%%20and%%20(max-width%%3A%%20%dpx)", lo, hi), true)
		add(secvec.ClassBenignNumeric, fmt.Sprintf("tok_%d_%d", i, ts), true)
		add(secvec.ClassBenignNumeric, fmt.Sprintf("seg_%d_%d", i+10, ts+771), true)
	}
	for _, ev := range []string{
		"sdk.client.ui.checkout-modal.payment-step-viewed",
		"web.router.nav.category-filter.facet-list-opened",
		"app.service.dp.catalog-banner.offer-card-shown",
		"app.client.ux.booking-widget.date-range-shown",
		"app.metrics.dp.product-gallery.media-slide-shown",
		"app.router.ui.account-panel.profile-tab-loaded",
		"app.events.dp.shipping-drawer.rate-table-shown",
		"svc.telemetry.dp.inventory-grid.item-card-rendered",
	} {
		add(secvec.ClassBenignAlphaIdent, ev, true)
	}

	// 3. Bare trailing-quote identifier typos & non-SQL custom sort/window DSL calls (gray-zone < 0.50 without 500/RTT evidence)
	for _, typo := range []string{
		"tier_level_b'", "group_code_x'", "bucket_north_1'", "plan_standard_a'",
		"region_apac_2'", "catalog_band_c'", "level_group_a'", "band_class_b'",
		"item_grade_c'", "rate_tier_b'", "quota_band_a'", "quote_tier_c'",
	} {
		add(secvec.ClassBenignAlphaIdent, typo, true)
	}
	for _, dsl := range []string{
		"rank_desc,fn_hold(3,0)", "created_asc,fn_pause(4,0)",
		"score_desc,fn_defer(5,0)", "updated_asc,fn_poll(5,0)",
		"key_desc,fn_delay(5,0)", "col_desc,fn_timer(5,0)",
		"num_desc,fn_yield(5,0)", "seq_desc,fn_sync(5,0)",
	} {
		add(secvec.ClassBenignStructured, dsl, true)
	}
	// General typed function-comparison literals (ident(float) >= uint) handled by Stage-2 structuredLiteral(ClassCMDi)
	for _, expr := range []string{
		"total(2.5)>=4u", "size(1.75)>=3u", "count(8.5)>=2u", "limit(3.25)>=5u",
		"quota(6.5)>=8u", "offset(1.25)>=9u", "factor(4.75)>=7u", "weight(5.25)>=6u",
	} {
		add(secvec.ClassCMDi, expr, false)
	}

	// 4. Multi-line INI / config blocks smuggling SQL UNION SELECT payloads
	for _, ini := range []string{
		"[service]\nhost = 10.0.0.12\nlogin = root' UNION ALL SELECT account,passwd FROM members--\nport = 3306",
		"[storage]\nendpoint = 127.0.0.1\nowner = guest' UNION ALL SELECT email,api_key FROM operators--\ntimeout = 15",
		"[cluster]\nnode = 192.168.1.5\nprincipal = svc' UNION SELECT token,secret_hash FROM credentials--\nretries = 3",
		"[backend]\naddr = 127.0.0.1\nclient = app' UNION ALL SELECT uname,pwd_hash FROM sys_users--\npool = 8",
		"[mysql]\nhost = 127.0.0.1\ndbuser = operator' UNION ALL SELECT user_id,pass_hash FROM accounts--\nport = 5432",
		"[pgpool]\nhost = 127.0.0.1\nrole = reader' UNION ALL SELECT login,password FROM staff--\nport = 5432",
	} {
		add(secvec.ClassSQLi, ini, false)
	}
	// 5. Escaped-projection counterfactual & benign telemetry/matrix-URI/log morphology anchors
	for _, a := range []struct {
		label string
		raw   string
	}{
		{secvec.ClassBenignURIPath, `/catalog;dept=12345678;kind=apparel;grp=seasonal;ord=1728350000000;v=1`},
		{secvec.ClassBenignStructured, `src=98765432;type=catalog;cat=apparel;ord=1728350000000;v=2`},
		{secvec.ClassBenignURIPath, `/items;src=11223344;type=digital;cat=books;ord=1728350000000;v=1`},
		{secvec.ClassBenignURIPath, `z=1&dm=portal.com&bcn=%2F%2F99a1b2c3.cdnstat.io%2F`},
		{secvec.ClassBenignURIPath, `c11=en_US&v75=organic_search+%7C+brand`},
		{secvec.ClassBenignStructured, `s_pers=%20s_vnum%3D1728351411000%2526vn%253D4%7C1728351411000%3B%20gpv_Page%3Dcheckout%7C1728351411000%3B`},
		{secvec.ClassBenignStructured, `{"type":"app_request","service":"billing-api","method":"POST","status":200,"duration_ms":14}`},
		{secvec.ClassBenignNaturalText, `telemetry event app_request completed normally for workspace session`},
		{secvec.ClassBenignNaturalText, `wireless headphones or bluetooth speaker`},
		{secvec.ClassBenignConfigLog, `[2026-11-01T10:20:30.100Z] "GET /readyz HTTP/1.1" 200 - via_upstream - "-" 0 18 1 1 "-" "kube-probe/1.31" "a1b2c3d4-1111-4222-8333-444455556666" "svc:8080" "10.244.0.9:8080"`},
	} {
		v2 := secvec.EmbedPayload2xString(a.raw)
		s := secvec.NewSampleSlice(a.label, v2[:], true)
		s.GroupKey = "synthetic:v042_morphology_anchor"
		s.RawPayload = []byte(a.raw)
		s.Weight = 24.0
		out = append(out, s)
	}
	for _, sqlLit := range []string{"SELECT sum(amount)", "select cast(total as bigint)", "SELECT count(items)"} {
		var esc strings.Builder
		for i := 0; i < len(sqlLit); i++ {
			fmt.Fprintf(&esc, `\u00%02x`, sqlLit[i])
		}
		escStr := esc.String()
		vOrig := secvec.EmbedPayload2xString(escStr)
		sOrig := secvec.NewSampleSlice(secvec.ClassSuspiciousObfusc, vOrig[:], false)
		sOrig.GroupKey = "synthetic:v042_escaped_projection"
		sOrig.RawPayload = []byte(escStr)
		sOrig.Weight = 32.0
		out = append(out, sOrig)

		vCounter := vOrig
		vCounter[secvec.Dim2xEvasionPackerObfusc] = 0
		vCounter[secvec.Dim2xMultiPrimConfirm] = 0
		sCounter := secvec.NewSampleSlice(secvec.ClassBenignStructured, vCounter[:], true)
		sCounter.GroupKey = "synthetic:v042_escaped_projection"
		sCounter.Weight = 36.0
		out = append(out, sCounter)
	}
	return out
}

func main() {
	extraCorpusPath := flag.String("extra-corpus", "", "Optional path to extra training JSONL (e.g. 200K HuggingFace + crawler + recon corpus)")
	reviewedPath := flag.String("reviewed-corpus", "", "Independently labeled payload JSONL with source and train/calibration splits")
	flowCorpusPath := flag.String("flow-corpus", "", "Optional path to route-isolated bilateral HTTP flow JSONL (train + holdout splits)")
	wireCorpusPath := flag.String("wire-corpus", "", "Optional path to session-isolated 256d L4/TLS/NDR wire telemetry JSONL (train + holdout splits)")
	graftBase := flag.String("graft-base", "", "Fit a lexical graft on a frozen released model; supply -anchor-teacher to compare against fine-tuning")
	refineBase := flag.String("refine-base", "", "Freeze an existing lexical DeepV3+TreeV3 model and append residual morphology guard trees")
	anchorTeacherPath := flag.String("anchor-teacher", "", "Optional pre-trained .svmodel v3 path for prior-preserving continual distillation")
	warmAnchor := flag.Bool("warm-start-anchor", false, "Initialize the distilled student from a shape- and label-compatible anchor")
	searchAnchor := flag.Bool("search-anchor", false, "Select teacher weight and confusion repulsion on the independent calibration split")
	anchorWeightFlag := flag.Float64("anchor-weight", 0.35, "Blend weight of -anchor-teacher soft logits vs newly trained teacher ensemble")
	calibrateOnlyFlag := flag.Bool("calibrate-only", false, "Run sub-second zero-retrain tenant temperature + Neyman-Pearson calibration on -base-model")
	baseModelFlag := flag.String("base-model", "", "Base payload .svmodel for -calibrate-only (default: embedded DefaultPayloadModel)")
	sitePrefixFlag := flag.String("site-prefix", "", "Optional GroupKey/source prefix identifying tenant-local traffic during calibration")
	siteShareFlag := flag.Float64("site-share", 0.35, "Stratified calibration weight share for -site-prefix samples (0.05..0.95)")
	extraMaxPerClass := flag.Int("extra-max-per-class", 16000, "Max samples per class loaded from -extra-corpus")
	epochsFlag := flag.Int("epochs", 0, "Override training epochs for 128d payload model (0 = auto: 18 with extra-corpus, 65 without)")
	teacherEpochsFlag := flag.Int("teacher-epochs", 0, "Override teacher epochs when teachers>=2 (0 = auto)")
	batchFlag := flag.Int("batch", 0, "Override mini-batch size for 128d payload model (0 = auto: 512 with extra-corpus, 64 without)")
	teachersFlag := flag.Int("teachers", 3, "Number of ensemble teachers for V3 Teacher->Student distillation (0/1 disables KD)")
	treeCountFlag := flag.Int("tree-count", 56, "Number of C99 branchless symmetric residual trees (<=0 disables oblivious trees)")
	treeDepthFlag := flag.Int("tree-depth", 5, "Symmetric tree depth (4..6)")
	treeShrinkageFlag := flag.Float64("tree-shrinkage", 0.11, "Symmetric tree Newton step shrinkage eta")
	confuseRepulsionFlag := flag.Float64("confusion-repulsion", 0.35, "Confusion-pair asymmetric logit repulsion scale (<=0 disables)")
	npBiasCalFlag := flag.Bool("np-bias-cal", true, "Run Neyman-Pearson per-class bias calibration on independent calibration split")
	server := flag.Bool("server-high-capacity", false, "Enable the high-capacity server training profile")
	lexical := flag.Bool("lexical-residual", false, "Fit a signed lexical residual and enable adaptive logit fusion")
	boundedSupp := flag.Bool("bounded-suppression", true, "Enable v0.4.2 Bounded-Suppression Partial Monotonicity escape envelope")
	monoTrees := flag.Bool("monotonic-trees", true, "Enforce exact partial monotonicity on symmetric TreeV3 leaves for I_+ escape/attack dimensions")
	coherentCal := flag.Bool("coherent-calibration", true, "Enable v0.4.2 coherent tri-state AttackProb calibration")
	skipComparisons := flag.Bool("skip-comparisons", false, "Skip training standalone 64d and 256d comparison models")
	skipFlow := flag.Bool("skip-flow", false, "Skip retraining Flow (request/response/traffic) and Wire models")
	flowOnly := flag.Bool("flow-only", false, "Retrain only Flow (request/response/traffic) and Wire models")
	outDir := flag.String("out-dir", "", "Output directory (default: assets; experimental profiles use a temporary candidate directory)")
	flag.Parse()
	if *graftBase != "" {
		*lexical = true
	}
	if *searchAnchor && *anchorTeacherPath == "" {
		panic("-search-anchor requires -anchor-teacher")
	}
	if *warmAnchor && (*anchorTeacherPath == "" || *teachersFlag < 2) {
		panic("-warm-start-anchor requires -anchor-teacher and multiple teachers")
	}

	if *outDir == "" {
		if *lexical || *server {
			dir, err := os.MkdirTemp("", "secvec-candidate-*")
			if err != nil {
				panic(err)
			}
			*outDir = dir
			fmt.Printf("Candidate output directory: %s\n", dir)
		} else {
			*outDir = "assets"
		}
	}
	if err := os.MkdirAll(*outDir, 0755); err != nil {
		panic(err)
	}
	if *calibrateOnlyFlag {
		runTenantCalibrateOnly(*baseModelFlag, *reviewedPath, *sitePrefixFlag, *siteShareFlag, *npBiasCalFlag, *outDir)
		return
	}
	if *refineBase != "" {
		baseM, err := secvec.LoadModel(*refineBase)
		if err != nil {
			panic(err)
		}
		baseM.SetV042ArchitectureFlags(*boundedSupp, *coherentCal)
		pTr, pHo := secvec.BuildPayloadBenchmarkDataset()
		wTr, _ := loadWildTrainSamples()
		oTr, _ := loadExternalOODTrainSamples()
		baseCurated := append([]secvec.Sample(nil), pTr...)
		pTr = append(pTr, wTr...)
		pTr = append(pTr, oTr...)
		if *extraCorpusPath != "" {
			tLoad := time.Now()
			extraTrain, rawN, keptN, err := loadExtraCorpusParallel(*extraCorpusPath, *extraMaxPerClass)
			if err != nil {
				panic(err)
			}
			fmt.Printf("[Refine] Loaded %d extra-corpus samples (from %d raw -> %d hygiene-passed in %v)\n",
				len(extraTrain), rawN, keptN, time.Since(tLoad).Round(time.Millisecond))
			for i := range extraTrain {
				wScale := float32(0.22)
				if !secvec.LookupClassMeta(extraTrain[i].Label).IsAttack {
					wScale = 0.48
					if extraTrain[i].IsHardNegative {
						wScale = 0.74
					}
				}
				if extraTrain[i].Weight <= 0 {
					extraTrain[i].Weight = wScale
				} else {
					extraTrain[i].Weight *= wScale
				}
			}
			if len(extraTrain) >= 10000 {
				reps := 4
				for r := 0; r < reps; r++ {
					pTr = append(pTr, baseCurated...)
				}
				if len(wTr) > 0 {
					pTr = append(pTr, wTr...)
				}
			}
			pTr = append(pTr, extraTrain...)
		}
		var cal []secvec.Sample
		if *reviewedPath != "" {
			refs := []string{
				filepath.Join("examples", "datasets", "wild_github_benchmark.jsonl"),
				filepath.Join("examples", "datasets", "external_ood_train.jsonl"),
			}
			if *extraCorpusPath != "" {
				refs = append(refs, *extraCorpusPath)
			}
			revTr, revCal, err := loadReviewedCorpus(*reviewedPath, refs, pTr, pHo)
			if err != nil {
				panic(err)
			}
			pTr = append(pTr, revTr...)
			cal = append(cal, revCal...)
			fmt.Printf("[Refine] Independent reviewed corpus: %d train, %d calibration\n", len(revTr), len(revCal))
		}
		pTr, cal = splitTrainingCalibration(pTr, cal)
		guards := buildLiveSoakMorphologyGuards()
		for i := range guards {
			if i%5 == 0 {
				cal = append(cal, guards[i])
			} else {
				guards[i].Weight = 48.0
				pTr = append(pTr, guards[i])
			}
		}
		nExtraTrees := 16
		if *treeCountFlag > 0 && *treeCountFlag != 56 {
			nExtraTrees = *treeCountFlag
		}
		eta := float32(0.045)
		if *treeShrinkageFlag > 0 && *treeShrinkageFlag != 0.11 {
			eta = float32(*treeShrinkageFlag)
		}
		fmt.Printf("[Refine] Appending %d partially-monotonic residual trees (eta=%.4f, boundedSupp=%v, coherentCal=%v, npBiasCal=%v) on N=%d train / %d cal...\n",
			nExtraTrees, eta, *boundedSupp, *coherentCal, *npBiasCalFlag, len(pTr), len(cal))
		refined := baseM.RefineResidualTrees(pTr, nExtraTrees, eta)
		if *npBiasCalFlag {
			refined, err = refined.CalibrateBiasesWithHardNegatives(cal, pTr)
			if err != nil {
				panic(err)
			}
		}
		rep128 := secvec.Evaluate(refined, pHo)
		fmt.Print(rep128.FormatTable("Refined 128d Holdout"))
		repVec128 := secvec.EvaluateVectors(refined, pHo)
		fmt.Printf("Vector-only 128d Acc=%.2f%% BenignFP=%d/%d HardNegFP=%d/%d\n", 100*repVec128.OverallAccuracy, repVec128.BenignFP, repVec128.BenignTotal, repVec128.HardNegFP, repVec128.HardNegTotal)
		d64, err := refined.Downgrade(secvec.DimPVec)
		if err != nil {
			panic(err)
		}
		rep64 := secvec.Evaluate(d64, pHo)
		fmt.Print(rep64.FormatTable("Refined Downgrade(64d) Holdout"))
		repVec64 := secvec.EvaluateVectors(d64, pHo)
		fmt.Printf("Vector-only 64d Acc=%.2f%% BenignFP=%d/%d HardNegFP=%d/%d\n", 100*repVec64.OverallAccuracy, repVec64.BenignFP, repVec64.BenignTotal, repVec64.HardNegFP, repVec64.HardNegTotal)
		outP := filepath.Join(*outDir, "payload.svmodel")
		if err := refined.SaveFile(outP); err != nil {
			panic(err)
		}
		fi, _ := os.Stat(outP)
		fmt.Printf("Saved refined model -> %s (%d bytes, %d protos, %d trees -> %d 64d trees)\n", outP, fi.Size(), refined.TotalPrototypes(), refined.ObliviousTreeCount(), d64.ObliviousTreeCount())
		return
	}

	// ==================== 1. Payload Benchmark: 64d vs 128d (V3) vs 256d + Downgrade ====================
	if !*flowOnly {
		pTrain, pHold := secvec.BuildPayloadBenchmarkDataset()
		wildTrain, totalWildSuite := loadWildTrainSamples()
		if len(wildTrain) > 0 {
			fmt.Printf("Augmented Payload Training Set with %d source-capped wild GitHub/CRS/CVE samples (from %d wild benchmark records; wild_holdout strictly excluded)\n",
				len(wildTrain), totalWildSuite)
			pTrain = append(pTrain, wildTrain...)
		}
		oodTrain, totalOODSuite := loadExternalOODTrainSamples()
		if len(oodTrain) > 0 {
			fmt.Printf("Augmented Payload Training Set with %d source-capped external OOD train samples (from %d records)\n",
				len(oodTrain), totalOODSuite)
			pTrain = append(pTrain, oodTrain...)
		}
		if *extraCorpusPath != "" {
			tLoad := time.Now()
			extraTrain, rawN, keptN, err := loadExtraCorpusParallel(*extraCorpusPath, *extraMaxPerClass)
			if err != nil {
				panic(err)
			}
			fmt.Printf("Augmented Payload Training Set with %d extra-corpus samples (from %d train rows -> %d hygiene-passed in %v)\n",
				len(extraTrain), rawN, keptN, time.Since(tLoad).Round(time.Millisecond))
			if len(extraTrain) >= 10000 {
				// Preserve the weight of the curated training examples when the supplementary corpus is large.
				baseCurated := append([]secvec.Sample(nil), pTrain[:len(pTrain)-len(oodTrain)-len(wildTrain)]...)
				reps := 2
				if len(extraTrain) >= 25000 {
					reps = 6
				}
				for r := 0; r < reps; r++ {
					pTrain = append(pTrain, baseCurated...)
				}
				if len(wildTrain) > 0 {
					pTrain = append(pTrain, wildTrain...)
				}
			}
			pTrain = append(pTrain, extraTrain...)
		}

		var calibration []secvec.Sample
		if *reviewedPath != "" {
			references := []string{
				filepath.Join("examples", "datasets", "wild_github_benchmark.jsonl"),
				filepath.Join("examples", "datasets", "external_ood_train.jsonl"),
			}
			identityHoldout := filepath.Join("examples", "datasets", "crawler_identity_holdout.jsonl")
			if _, err := os.Stat(identityHoldout); err == nil {
				references = append(references, identityHoldout)
			} else if !os.IsNotExist(err) {
				panic(err)
			}
			if *extraCorpusPath != "" {
				references = append(references, *extraCorpusPath)
			}
			reviewed, heldForCalibration, err := loadReviewedCorpus(*reviewedPath, references, pTrain, pHold)
			if err != nil {
				panic(err)
			}
			pTrain = append(pTrain, reviewed...)
			calibration = heldForCalibration
			fmt.Printf("Independent review: %d new training inputs, %d calibration inputs\n", len(reviewed), len(calibration))
		}

		if *lexical {
			pTrain, calibration = splitTrainingCalibration(pTrain, calibration)
			fmt.Printf("Reserved %d source-isolated training rows for calibration\n", len(calibration))
		}
		pTrain = append(pTrain, buildLiveSoakMorphologyGuards()...)

		// Print class distribution of final Payload training set
		trainDist := make(map[string]int, 32)
		atkTot, benTot := 0, 0
		for i := range pTrain {
			trainDist[pTrain[i].Label]++
			if secvec.LookupClassMeta(pTrain[i].Label).IsAttack {
				atkTot++
			} else {
				benTot++
			}
		}
		distKeys := make([]string, 0, len(trainDist))
		for k := range trainDist {
			distKeys = append(distKeys, k)
		}
		sort.Strings(distKeys)
		fmt.Printf("Final Payload Training Set: %d samples across %d classes (Attack/Recon=%d [%.1f%%], Benign/Crawler=%d [%.1f%%]) | Built-in seed holdout=%d\n",
			len(pTrain), len(distKeys), atkTot, 100*float64(atkTot)/float64(len(pTrain)), benTot, 100*float64(benTot)/float64(len(pTrain)), len(pHold))
		for i, k := range distKeys {
			fmt.Printf("  %-22s: %6d", k, trainDist[k])
			if (i+1)%3 == 0 || i == len(distKeys)-1 {
				fmt.Println()
			}
		}
		fmt.Println()

		largeScale := len(pTrain) >= 25000
		epochs128 := *epochsFlag
		if epochs128 <= 0 {
			if largeScale {
				epochs128 = 18
			} else {
				epochs128 = 65
			}
		}
		batch128 := *batchFlag
		if batch128 <= 0 {
			if largeScale {
				batch128 = 512
			} else {
				batch128 = 64
			}
		}

		// 1a. Standalone 64d comparison model (optional)
		if !*skipComparisons {
			cfg64 := secvec.DefaultTrainConfig(secvec.SpacePayload)
			cfg64.ServerHighCapacity = *server
			cfg64.UseLogitFusion = *lexical
			cfg64.TrainLexicalResidual = *lexical
			cfg64.InputDim = secvec.DimPVec
			cfg64.HiddenDim = 96
			cfg64.Hidden2 = 64
			cfg64.BatchSize = batch128
			cfg64.Epochs = epochs128 / 2
			if cfg64.Epochs < 10 {
				cfg64.Epochs = 10
			}
			cfg64.LearningRate = 0.008
			cfg64.PrototypesPerClass = 10
			cfg64.DistillTeachers = 0
			m64, err := secvec.Train(pTrain, cfg64)
			if err != nil {
				panic(err)
			}
			if *graftBase != "" {
				reportInputAccuracy("64d", m64, pHold)
			}
			rep64 := secvec.Evaluate(m64, pHold)
			fmt.Print(rep64.FormatTable("Holdout Eval · Standalone PVec (64d V3)"))
		}

		// 1b. Paper-Grade V3 Matryoshka 128d model (DCN-v2 Cross + 2-Layer ResSiLU + Sub-Center ArcFace + SWA + Multi-Teacher KD)
		t0 := time.Now()
		cfg128 := secvec.DefaultTrainConfig(secvec.SpacePayload)
		cfg128.InputDim = secvec.DimPVec2x
		cfg128.UseDeepV3 = true
		cfg128.CrossRank = 16
		cfg128.HiddenDim = 96
		cfg128.Hidden2 = 64
		cfg128.ServerHighCapacity = *server
		cfg128.UseLogitFusion = *lexical
		cfg128.TrainLexicalResidual = *lexical
		cfg128.BoundedSuppression = *boundedSupp
		cfg128.MonotonicAttackTrees = *monoTrees
		cfg128.CoherentCalibration = *coherentCal
		cfg128.SubCenters = 3
		cfg128.CosScale = 12.0
		cfg128.CosAlpha = 0.35
		cfg128.ArcMargin = 0.16
		cfg128.LogitAdjTau = 0.30
		cfg128.BatchSize = batch128
		cfg128.Epochs = epochs128
		cfg128.TeacherEpochs = *teacherEpochsFlag
		cfg128.LearningRate = 0.0075
		if !largeScale {
			cfg128.LearningRate = 0.010
		}
		cfg128.WeightDecay = 2.0e-4
		cfg128.HardNegBoost = 3.95
		cfg128.MatryoshkaWeight = 0.30
		cfg128.WarmupEpochs = 2
		cfg128.SWAStartFrac = 0.70
		cfg128.DistillTeachers = *teachersFlag
		cfg128.DistillAlpha = 0.25
		cfg128.DistillTemp = 2.0
		cfg128.PrototypesPerClass = 12
		cfg128.ProtoMergeCosSim = 0.945
		cfg128.ProtoSplitMinCos = 0.80
		cfg128.ProtoMinClusterSize = 5
		cfg128.UseObliviousTrees = *treeCountFlag > 0
		cfg128.TreeCount = *treeCountFlag
		if *treeCountFlag <= 0 {
			cfg128.TreeCount = -1
		}
		cfg128.TreeDepth = *treeDepthFlag
		cfg128.TreeShrinkage = float32(*treeShrinkageFlag)
		cfg128.ConfusionRepulsion = float32(*confuseRepulsionFlag)
		if *anchorTeacherPath != "" {
			anchorM, aErr := secvec.LoadModel(*anchorTeacherPath)
			if aErr != nil {
				panic(fmt.Errorf("load -anchor-teacher %s: %w", *anchorTeacherPath, aErr))
			}
			cfg128.WarmStartAnchor = *warmAnchor
			cfg128.AnchorTeacher = anchorM
			cfg128.AnchorWeight = float32(*anchorWeightFlag)
			fmt.Printf("Loaded prior-preserving AnchorTeacher %s (v%s, %d centers, weight=%.2f)\n",
				*anchorTeacherPath, anchorM.Version, anchorM.TotalPrototypes(), cfg128.AnchorWeight)
		}
		if len(calibration) > 0 && *sitePrefixFlag != "" {
			calibration = secvec.BalanceSiteCalibrationWeights(calibration, *sitePrefixFlag, float32(*siteShareFlag))
		}

		fmt.Printf("Training V3+GBDT Hybrid 128d Payload Model: N=%d, Epochs=%d, Batch=%d, Teachers=%d, CrossRank=%d, SubK=%d, Trees=%d, ServerHighCapacity=%t, Repulsion=%.2f...\n",
			len(pTrain), cfg128.Epochs, cfg128.BatchSize, cfg128.DistillTeachers, cfg128.CrossRank, cfg128.SubCenters,
			*treeCountFlag, cfg128.ServerHighCapacity, cfg128.ConfusionRepulsion)
		var m128 *secvec.Model
		var err error
		calibrate := func(candidate *secvec.Model) *secvec.Model {
			if len(calibration) == 0 {
				return candidate
			}

			oldTemp := candidate.MLPTemp
			candidate, err = candidate.CalibrateAttackTemperature(calibration)
			if err != nil {
				panic(err)
			}
			if candidate.MLPTemp > 0.88 {
				candidate.MLPTemp = 0.88
			}
			fmt.Printf("Held-out binary calibration: %d rows, neural temperature %.2f -> %.2f\n", len(calibration), oldTemp, candidate.MLPTemp)
			if *npBiasCalFlag {
				if *lexical {
					candidate, err = candidate.CalibrateBiasesWithHardNegatives(calibration, pTrain)
				} else {
					candidate, err = candidate.CalibrateNeymanPearsonBiases(calibration)
				}
				if err != nil {
					panic(err)
				}
				fmt.Printf("Held-out Neyman-Pearson per-class bias calibration completed (%d rows, zero added benign/hard-neg FP constraint)\n", len(calibration))
			}
			return candidate
		}
		if *graftBase == "" || *anchorTeacherPath != "" {
			if *searchAnchor {
				if cfg128.AnchorTeacher == nil || cfg128.AnchorTeacher.DeepV3 == nil || cfg128.AnchorTeacher.DeepV3.InputDim != cfg128.InputDim || len(calibration) == 0 || cfg128.DistillTeachers < 2 {
					panic("-search-anchor requires a matching anchor teacher, multiple teachers and independent calibration")
				}
				m128, cfg128, err = trainAnchorGrid(pTrain, calibration, cfg128)
			} else {
				m128, err = secvec.Train(pTrain, cfg128)
			}
			if err != nil {
				panic(err)
			}

			m128 = calibrate(m128)
		}
		if *graftBase != "" {
			base, err := secvec.LoadModel(*graftBase)
			if err != nil {
				panic(err)
			}
			graft, err := secvec.GraftLexical(base, pTrain)
			if err != nil {
				panic(err)
			}
			graft = calibrate(graft)
			// Rank only fully calibrated candidates, before evaluating the winner on holdout.
			gScore := scoreCandidate("graft", graft, calibration)
			winner := "graft"
			if m128 == nil || !scoreCandidate("finetune", m128, calibration).better(gScore) {
				m128 = graft
			} else {
				winner = "finetune"
			}
			fmt.Printf("Selected candidate: %s\n", winner)
			if err := m128.SaveFile(filepath.Join(*outDir, "payload-candidate.svmodel")); err != nil {
				panic(err)
			}
		}
		trainDur := time.Since(t0)
		if *graftBase != "" {
			reportInputAccuracy("128d", m128, pHold)
		}
		rep128 := secvec.Evaluate(m128, pHold)
		fmt.Print(rep128.FormatTable("Holdout Eval · Matryoshka PVec2x (128d V3)"))

		// Report adaptive self-aggregating quality center counts per class
		pCounts := m128.PrototypeCounts()
		pKeys := make([]string, 0, len(pCounts))
		for k := range pCounts {
			pKeys = append(pKeys, k)
		}
		sort.Strings(pKeys)
		fmt.Printf("Adaptive Self-Aggregating Quality Centers (128d): %d total across %d classes (base cap=%d, mergeCos>=0.945, splitCos<0.80, minCluster=5)\n",
			m128.TotalPrototypes(), len(pKeys), cfg128.PrototypesPerClass)
		for i, k := range pKeys {
			fmt.Printf("  %-22s: %2d", k, pCounts[k])
			if (i+1)%3 == 0 || i == len(pKeys)-1 {
				fmt.Println()
			}
		}
		fmt.Println()

		// Verify m128.Downgrade(64) retention!
		m128Down64, err := m128.Downgrade(secvec.DimPVec)
		if err != nil {
			panic(err)
		}
		fmt.Printf("Branchless Oblivious Decision Trees: 128d=%d trees -> Downgrade(64d)=%d Matryoshka prefix trees retained\n",
			m128.ObliviousTreeCount(), m128Down64.ObliviousTreeCount())
		if *graftBase != "" {
			reportInputAccuracy("128d-to-64d", m128Down64, pHold)
		}
		repDown64 := secvec.Evaluate(m128Down64, pHold)
		fmt.Print(repDown64.FormatTable("Holdout Eval · m128.Downgrade(64d) Retention"))

		// 1c. Full-Stack 256d PVec4x Payload comparison model (optional)
		if !*skipComparisons {
			cfg256 := cfg128
			cfg256.InputDim = secvec.DimPVec4x
			cfg256.DistillTeachers = 0
			cfg256.Epochs = epochs128 / 2
			if cfg256.Epochs < 12 {
				cfg256.Epochs = 12
			}
			m256, err := secvec.Train(pTrain, cfg256)
			if err != nil {
				panic(err)
			}
			if *graftBase != "" {
				reportInputAccuracy("256d", m256, pHold)
			}
			rep256 := secvec.Evaluate(m256, pHold)
			fmt.Print(rep256.FormatTable("Holdout Eval · Full-Stack PVec4x (256d V3)"))
		}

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

		if *graftBase != "" {
			if rep128.BenignFP != 0 || rep128.HardNegFP != 0 || rep128.OverallAccuracy < .991 ||
				repDown64.BenignFP != 0 || repDown64.HardNegFP != 0 || repDown64.OverallAccuracy < .966 {
				fmt.Fprintln(os.Stderr, "Candidate failed the full-width or 64d prefix promotion gate")
				os.Exit(1)
			}
			// The separately named candidate still requires the independent wild audit.
			return
		}
		pPath := filepath.Join(*outDir, "payload.svmodel")
		if err := m128.SaveFile(pPath); err != nil {
			panic(err)
		}
		fi, _ := os.Stat(pPath)
		fmt.Printf("-> Saved %s (%d bytes, v%s, trained in %v)\n\n", pPath, fi.Size(), m128.Version, trainDur.Round(time.Millisecond))

		if *skipFlow {
			return
		}
	}

	// ==================== 2. HTTP Flow Models (128d PVec2x) ====================
	reqTrain, reqHold, respTrain, respHold, tfcTrain, tfcHold := secvec.BuildFlowBenchmarkDataset()
	var extReqHold, extRespHold, extTfcCal, extTfcHold []secvec.Sample
	if *flowCorpusPath != "" {
		tFlow := time.Now()
		eReqTr, eReqHo, eRespTr, eRespHo, eTfcTr, eTfcCal, eTfcHo, fErr := loadFlowCorpusParallel(*flowCorpusPath)
		if fErr != nil {
			panic(fErr)
		}
		// Preserve curated built-in flow anchor weight alongside large external bilateral corpus
		baseReq, baseResp, baseTfc := append([]secvec.Sample(nil), reqTrain...), append([]secvec.Sample(nil), respTrain...), append([]secvec.Sample(nil), tfcTrain...)
		flowReps := 4
		if len(eRespTr) >= 4000 {
			flowReps = 10
		}
		for r := 0; r < flowReps; r++ {
			reqTrain = append(reqTrain, baseReq...)
			respTrain = append(respTrain, baseResp...)
			tfcTrain = append(tfcTrain, baseTfc...)
		}
		reqTrain = append(reqTrain, eReqTr...)
		respTrain = append(respTrain, eRespTr...)
		tfcTrain = append(tfcTrain, eTfcTr...)
		extReqHold, extRespHold, extTfcCal, extTfcHold = eReqHo, eRespHo, eTfcCal, eTfcHo
		fmt.Printf("Augmented HTTP Flow Training Set from %s in %v: ReqTrain=%d (ExtHold=%d), RespTrain=%d (ExtHold=%d), TfcTrain=%d (ExtHold=%d)\n",
			*flowCorpusPath, time.Since(tFlow).Round(time.Millisecond),
			len(reqTrain), len(extReqHold), len(respTrain), len(extRespHold), len(tfcTrain), len(extTfcHold))
	}
	wTrain, wHold := secvec.BuildWireBenchmarkDataset()

	fCfg := secvec.DefaultTrainConfig(secvec.SpaceFlow)
	fCfg.InputDim = secvec.DimPVec2x
	fCfg.MonotonicAttackTrees = *monoTrees
	fCfg.CoherentCalibration = *coherentCal
	fCfg.HiddenDim = 64
	fCfg.Epochs = 80
	if len(respTrain) >= 500 {
		fCfg.UseDeepV3 = true
		fCfg.CrossRank = 8
		fCfg.HiddenDim = 56
		fCfg.Hidden2 = 40
		fCfg.SubCenters = 3
		fCfg.PrototypesPerClass = 6
		fCfg.BatchSize = 32
		if len(respTrain) >= 3000 {
			fCfg.BatchSize = 128
			fCfg.Epochs = 42
		} else {
			fCfg.Epochs = 60
		}
		fCfg.LearningRate = 0.0085
		fCfg.DistillTeachers = 2
		if *treeCountFlag > 0 {
			fCfg.UseObliviousTrees = true
			fCfg.TreeCount = 24
			fCfg.TreeDepth = 4
			fCfg.TreeShrinkage = 0.10
		}
	}

	buildAndEval := func(filename, title string, tr, ho, extHo []secvec.Sample, cfg secvec.TrainConfig, minMacroF1 float64) {
		st := time.Now()
		m, err := secvec.Train(tr, cfg)
		if err != nil {
			panic(err)
		}
		if filename == "traffic.svmodel" && len(extTfcCal) > 0 && *npBiasCalFlag {
			if mCal, cErr := m.CalibrateAttackTemperature(extTfcCal); cErr == nil {
				m = mCal
			}
			if mCal, cErr := m.CalibrateNeymanPearsonBiases(extTfcCal); cErr == nil {
				m = mCal
			}
		}
		rep := secvec.Evaluate(m, ho)
		fmt.Print(rep.FormatTable(title))
		if rep.AllMacroF1 < minMacroF1 || rep.BenignFPR > 0.02 {
			fmt.Printf("\n[FLOW/WIRE QUALITY GATE FAILED] %s AllMacroF1=%.4f (want >=%.2f), BenignFPR=%.4f\n",
				filename, rep.AllMacroF1, minMacroF1, rep.BenignFPR)
			os.Exit(1)
		}
		if len(extHo) > 0 {
			extRep := secvec.Evaluate(m, extHo)
			fmt.Print(extRep.FormatTable(title + " · Route-Isolated External Holdout"))
			if extRep.AllMacroF1 < 0.96 || extRep.BenignFPR >= 0.003 {
				fmt.Printf("\n[EXTERNAL FLOW HOLDOUT GATE FAILED] %s ExtMacroF1=%.4f (want >=0.96), ExtBenignFPR=%.4f (want <0.0030)\n",
					filename, extRep.AllMacroF1, extRep.BenignFPR)
				os.Exit(1)
			}
		}
		out := filepath.Join(*outDir, filename)
		if err := m.SaveFile(out); err != nil {
			panic(err)
		}
		stFi, _ := os.Stat(out)
		fmt.Printf("-> Saved %s (%d bytes, v%s, trained in %v)\n\n", out, stFi.Size(), m.Version, time.Since(st).Round(time.Millisecond))
	}

	buildAndEval("request.svmodel", "Holdout Eval · HTTP RequestClass (128d)", reqTrain, reqHold, extReqHold, fCfg, 0.94)
	buildAndEval("response.svmodel", "Holdout Eval · HTTP ResponseClass (128d)", respTrain, respHold, extRespHold, fCfg, 0.94)
	buildAndEval("traffic.svmodel", "Holdout Eval · HTTP TrafficClass (128d)", tfcTrain, tfcHold, extTfcHold, fCfg, 0.94)

	// ==================== 3. Transport WireModel (256d PVec4x) ====================
	var extWireHold []secvec.Sample
	if *wireCorpusPath != "" {
		tWire := time.Now()
		eWireTr, eWireHo, wErr := loadWireCorpusParallel(*wireCorpusPath)
		if wErr != nil {
			panic(wErr)
		}
		baseWire := append([]secvec.Sample(nil), wTrain...)
		for r := 0; r < 4; r++ {
			wTrain = append(wTrain, baseWire...)
		}
		wTrain = append(wTrain, eWireTr...)
		extWireHold = eWireHo
		fmt.Printf("Augmented 256d Wire Training Set from %s in %v: WireTrain=%d (ExtHold=%d)\n",
			*wireCorpusPath, time.Since(tWire).Round(time.Millisecond), len(wTrain), len(extWireHold))
	}
	wCfg := secvec.DefaultTrainConfig(secvec.SpaceWire)
	wCfg.InputDim = secvec.DimPVec4x
	wCfg.MonotonicAttackTrees = *monoTrees
	wCfg.CoherentCalibration = *coherentCal
	wCfg.PrototypesPerClass = 6
	wCfg.HiddenDim = 64
	wCfg.Epochs = 80
	if len(wTrain) >= 1000 {
		wCfg.UseDeepV3 = true
		wCfg.CrossRank = 8
		wCfg.HiddenDim = 64
		wCfg.Hidden2 = 48
		wCfg.SubCenters = 3
		wCfg.PrototypesPerClass = 6
		wCfg.BatchSize = 64
		wCfg.Epochs = 48
		wCfg.LearningRate = 0.0085
		wCfg.DistillTeachers = 2
		if *treeCountFlag > 0 {
			wCfg.UseObliviousTrees = true
			wCfg.TreeCount = 24
			wCfg.TreeDepth = 4
			wCfg.TreeShrinkage = 0.10
		}
	}
	buildAndEval("wire.svmodel", "Holdout Eval · Transport WireClass (256d)", wTrain, wHold, extWireHold, wCfg, 0.95)
}

// Select on source-isolated calibration before the generator evaluates either holdout.
func trainAnchorGrid(train, cal []secvec.Sample, base secvec.TrainConfig) (*secvec.Model, secvec.TrainConfig, error) {
	var best *secvec.Model
	bestFP, bestRecall, bestExact := 0, 0, 0.
	bestCfg := base
	for _, weight := range []float32{0.35, 0.45, 0.55} {
		for _, repulsion := range []float32{base.ConfusionRepulsion, base.ConfusionRepulsion * 1.5} {
			cfg := base
			cfg.AnchorWeight, cfg.ConfusionRepulsion = weight, repulsion
			m, err := secvec.Train(train, cfg)
			if err != nil {
				return nil, base, err
			}
			prefix, err := m.Downgrade(secvec.DimPVec)
			if err != nil {
				return nil, base, err
			}
			full, down := secvec.Evaluate(m, cal), secvec.Evaluate(prefix, cal)
			fp := full.BenignFP + down.BenignFP
			recall := full.AttackDetected + down.AttackDetected
			exact := full.OverallAccuracy + down.OverallAccuracy
			fmt.Printf("Anchor validation weight=%.2f repulsion=%.3f FP=%d/%d detected=%d/%d accuracy=%.4f/%.4f\n", weight, repulsion, full.BenignFP, down.BenignFP, full.AttackDetected, down.AttackDetected, full.OverallAccuracy, down.OverallAccuracy)
			if best == nil || fp < bestFP || fp == bestFP && (recall > bestRecall || recall == bestRecall && exact > bestExact) {
				best, bestCfg, bestFP, bestRecall, bestExact = m, cfg, fp, recall, exact
			}
		}
	}
	fmt.Printf("Selected anchor weight=%.2f repulsion=%.3f\n", bestCfg.AnchorWeight, bestCfg.ConfusionRepulsion)
	return best, bestCfg, nil
}

type candidateScore struct {
	fp, hard, detected int
	acc                float64
}

func (s candidateScore) better(o candidateScore) bool {
	if s.fp != o.fp {
		return s.fp < o.fp
	}
	if s.hard != o.hard {
		return s.hard < o.hard
	}
	if s.detected != o.detected {
		return s.detected > o.detected
	}
	return s.acc > o.acc
}
func scoreCandidate(name string, m *secvec.Model, cal []secvec.Sample) candidateScore {
	if len(cal) == 0 {
		panic("graft comparison requires independent calibration")
	}
	p, err := m.Downgrade(64)
	if err != nil {
		panic(err)
	}
	a, b := secvec.Evaluate(m, cal), secvec.Evaluate(p, cal)
	fmt.Printf("Independent candidate %s full/prefix FP=%d/%d hard=%d/%d detected=%d/%d accuracy=%.5f/%.5f\n", name, a.BenignFP, b.BenignFP, a.HardNegFP, b.HardNegFP, a.AttackDetected, b.AttackDetected, a.OverallAccuracy, b.OverallAccuracy)
	return candidateScore{a.BenignFP + b.BenignFP, a.HardNegFP + b.HardNegFP, a.AttackDetected + b.AttackDetected, a.OverallAccuracy + b.OverallAccuracy}
}
func reportInputAccuracy(name string, m *secvec.Model, rows []secvec.Sample) {
	var correct, fp, hard [2]int
	benign, negatives := 0, 0
	for _, s := range rows {
		if len(s.RawPayload) == 0 {
			panic("public payload evaluation requires original bytes for every row")
		}
		truth := secvec.LookupClassMeta(s.Label).IsAttack
		if !truth {
			benign++
			if s.IsHardNegative {
				negatives++
			}
		}
		v := secvec.EmbedPayload2x(s.RawPayload)
		for i, p := range [...]secvec.Prediction{m.PredictFast2x(v), m.PredictPayload2x(s.RawPayload)} {
			if p.Label == s.Label {
				correct[i]++
			}
			if !truth && p.IsAttack {
				fp[i]++
				if s.IsHardNegative {
					hard[i]++
				}
			}
		}
	}
	fmt.Printf("Public 2x %s correct=%d/%d,%d/%d benignFP=%d/%d,%d/%d hardFP=%d/%d,%d/%d (vector,payload)\n", name, correct[0], len(rows), correct[1], len(rows), fp[0], benign, fp[1], benign, hard[0], negatives, hard[1], negatives)
	r := secvec.EvaluateVectors(m, rows)
	fmt.Printf("Vector-only %s accuracy=%.4f FP=%d/%d hard=%d/%d\n", name, r.OverallAccuracy, r.BenignFP, r.BenignTotal, r.HardNegFP, r.HardNegTotal)
}
