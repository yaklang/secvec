package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yaklang/secvec"
)

type MineFailureSample struct {
	ID         string  `json:"id"`
	Source     string  `json:"source"`
	TrueLabel  string  `json:"true_label"`
	PredLabel  string  `json:"pred_label"`
	PredConf   float32 `json:"pred_conf"`
	AttackProb float32 `json:"attack_prob"`
	MaxPrim    float32 `json:"max_prim"`
	MaxSupp    float32 `json:"max_supp"`
	Length     int     `json:"length"`
	Signals    string  `json:"signals"`
	Preview    string  `json:"preview"`
}

type MineClusterSummary struct {
	ClusterKey    string              `json:"cluster_key"`
	Category      string              `json:"category"` // "weak_prim_fn" | "cross_class_confusion" | "benign_fp_boundary"
	Count         int                 `json:"count"`
	Examples      []MineFailureSample `json:"examples"`
	DSRootCause   string              `json:"ds_root_cause,omitempty"`
	DSRuleUpgrade string              `json:"ds_rule_upgrade,omitempty"`
}

type BlindSpotMiningReport struct {
	TotalScannedTrainRows int                  `json:"total_scanned_train_rows"`
	WeakPrimFNCount       int                  `json:"weak_prim_fn_count"`
	CrossClassConfCount   int                  `json:"cross_class_confusion_count"`
	BenignFPBoundaryCount int                  `json:"benign_fp_boundary_count"`
	ConfusionPairs        map[string]int       `json:"confusion_pairs"`
	Clusters              []MineClusterSummary `json:"clusters"`
}

const miningSystemPrompt = `You are a Principal Security Feature Engineer analyzing 128d white-box feature blind spots and false-positive boundaries in SecVec v0.2.6 (scanned strictly on training splits).
For each failure cluster in the input JSON array, analyze why current white-box dimensions missed, confused, or false-positived on those examples, and propose a concrete single-pass O(N) lexical/structural rule or cross-dimension disambiguation rule (compatible with Teddy-M3 >=3-byte lowercase literals and zero false positives on ordinary prose/code).

Return ONLY a valid JSON array (no markdown fences). Each element MUST have exact keys:
{"cluster_key":"...","ds_root_cause":"concise 1-2 sentence diagnosis","ds_rule_upgrade":"actionable >=3-byte literal/structural/disambiguation rule"}`

type llmClusterVerdict struct {
	ClusterKey    string `json:"cluster_key"`
	DSRootCause   string `json:"ds_root_cause"`
	DSRuleUpgrade string `json:"ds_rule_upgrade"`
}

func ExecuteMining(repoRoot, cacheDir, modelPath string, q *QuarantineIndex, llm *LLMClient) (*BlindSpotMiningReport, error) {
	var pm *secvec.Model
	var err error
	if modelPath != "" {
		pm, err = secvec.LoadModel(modelPath)
	} else {
		pm, err = secvec.DefaultPayloadModel()
	}
	if err != nil {
		return nil, err
	}

	type trainCand struct {
		id     string
		source string
		label  string
		raw    string
	}
	var pool []trainCand

	// 1. Scan strictly training-only splits from wild_github_benchmark.jsonl (wild_train ONLY, !IsNeedle) & external_ood_train.jsonl
	for _, fn := range []string{"wild_github_benchmark.jsonl", "external_ood_train.jsonl"} {
		full := filepath.Join(repoRoot, "examples", "datasets", fn)
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			var r datasetRow
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			// STRICT ZERO-LEAKAGE GUARD: ONLY wild_train / train, NEVER wild_holdout or IsNeedle!
			if fn == "wild_github_benchmark.jsonl" {
				if r.Split != "wild_train" || r.IsNeedle {
					continue
				}
			} else if (r.Split != "" && r.Split != "train") || r.IsNeedle {
				continue
			}
			if r.Payload == "" || r.Label == "" {
				continue
			}
			pool = append(pool, trainCand{id: r.ID, source: r.Source, label: r.Label, raw: r.Payload})
		}
		_ = f.Close()
	}

	// 2. Scan cached cleaned corpora & CDN/stdlib chunks in .cache/corpora/ (already quarantined against holdouts)
	for _, fn := range []string{"payload_extra_clean.jsonl", "payload_reviewed_cal.jsonl"} {
		full := filepath.Join(cacheDir, fn)
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			var r datasetRow
			if json.Unmarshal(sc.Bytes(), &r) != nil || r.Payload == "" || r.Label == "" {
				continue
			}
			pool = append(pool, trainCand{id: r.ID, source: r.Source, label: r.Label, raw: r.Payload})
		}
		_ = f.Close()
	}
	// Also include raw CRS & CDN .min.js / Go stdlib training slices (checking quarantine first!)
	for _, rc := range append(harvestCRSDefensiveFixtures(cacheDir), append(harvestCDNMinifiedJS(cacheDir), harvestGoStdlibAndCleanHardNegs()...)...) {
		v := secvec.EmbedPayload2xString(rc.Payload)
		if quar, _ := q.CheckPayloadQuarantine(rc.Payload, v); quar {
			continue
		}
		if vd, ok := llm.payloadCache[hashKey(rc.HintLabel+"|"+rc.Payload)]; ok {
			if !vd.ValidClean || vd.Confidence < 0.92 {
				continue
			}
			pool = append(pool, trainCand{id: rc.ID, source: rc.Origin, label: vd.Label, raw: rc.Payload})
		} else if !rc.IsExternalHF {
			pool = append(pool, trainCand{id: rc.ID, source: rc.Origin, label: rc.HintLabel, raw: rc.Payload})
		}
	}

	rep := &BlindSpotMiningReport{
		TotalScannedTrainRows: len(pool),
		ConfusionPairs:        make(map[string]int),
	}
	clusterMap := make(map[string]*MineClusterSummary)
	addFailure := func(key, cat string, sample MineFailureSample) {
		cs, ok := clusterMap[key]
		if !ok {
			cs = &MineClusterSummary{ClusterKey: key, Category: cat}
			clusterMap[key] = cs
		}
		cs.Count++
		if len(cs.Examples) < 10 {
			cs.Examples = append(cs.Examples, sample)
		}
	}

	seen := make(map[[32]byte]bool, len(pool))
	for _, item := range pool {
		ck := normContentKey(item.raw)
		if seen[ck] {
			continue
		}
		seen[ck] = true

		meta := secvec.LookupClassMeta(item.label)
		if meta.Name != item.label {
			continue
		}
		v := secvec.EmbedPayload2xString(item.raw)
		if quar, _ := q.CheckPayloadQuarantine(item.raw, v); quar {
			continue
		}
		pred := pm.PredictFast2x(v)
		maxP := maxAttackSignal(&v)
		maxS := maxSuppressorSignal(&v)

		preview := strings.ReplaceAll(strings.ReplaceAll(item.raw, "\r", "\\r"), "\n", "\\n")
		if len(preview) > 220 {
			preview = preview[:110] + " ... " + preview[len(preview)-100:]
		}
		fs := MineFailureSample{
			ID:         item.id,
			Source:     item.source,
			TrueLabel:  item.label,
			PredLabel:  pred.Label,
			PredConf:   pred.Confidence,
			AttackProb: pred.AttackProb,
			MaxPrim:    maxP,
			MaxSupp:    maxS,
			Length:     len(item.raw),
			Signals:    activeSignalSummary(&v, pred),
			Preview:    preview,
		}

		if meta.IsAttack {
			if !pred.IsAttack || maxP < 0.30 {
				rep.WeakPrimFNCount++
				addFailure("fn_weak_prim:"+item.label, "weak_prim_fn", fs)
			} else if pred.Label != item.label {
				rep.CrossClassConfCount++
				pair := item.label + "->" + pred.Label
				rep.ConfusionPairs[pair]++
				addFailure("confusion:"+pair, "cross_class_confusion", fs)
			}
		} else {
			if pred.IsAttack || pred.AttackProb >= 0.32 {
				rep.BenignFPBoundaryCount++
				subKind := item.label
				if len(item.raw) >= 15000 && bytes.Contains([]byte(item.raw), []byte("function")) {
					subKind += "_large_bundle"
				} else if len(item.raw) >= 1000 && len(item.raw) < 15000 && (strings.HasPrefix(strings.TrimSpace(item.raw), "//") || strings.HasPrefix(strings.TrimSpace(item.raw), "/*")) {
					subKind += "_header_comment_plugin"
				}
				addFailure("fp_boundary:"+subKind+"->"+pred.Label, "benign_fp_boundary", fs)
			}
		}
	}

	keys := make([]string, 0, len(clusterMap))
	for k := range clusterMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return clusterMap[keys[i]].Count > clusterMap[keys[j]].Count
	})

	// Select top priority clusters covering all focus areas for deepseek-flash-cyber synthesis
	focusSubstrings := []string{
		"AtkPromptInjection", "AtkOpenRedirect", "AtkCMDi", "AtkDeserialization",
		"AtkCodeWebShell", "AtkXXE", "AtkNoSQLiLDAPi", "AtkSQLi", "AtkSSTI",
		"BenignCodeJS", "BenignMarkupDoc", "BenignNaturalText",
	}
	var topClusters []MineClusterSummary
	selected := make(map[string]bool)
	for _, k := range keys {
		cs := clusterMap[k]
		if cs.Count < 2 {
			continue
		}
		matchFocus := cs.Count >= 12
		if !matchFocus {
			for _, f := range focusSubstrings {
				if strings.Contains(k, f) {
					matchFocus = true
					break
				}
			}
		}
		if matchFocus && len(topClusters) < 24 {
			selected[k] = true
			topClusters = append(topClusters, *cs)
		}
	}

	fmt.Printf("[mine] Scanned %d unique training-only items: weak_prim_fn=%d, cross_class_conf=%d, benign_fp_boundary=%d (analyzing top %d clusters via deepseek-flash-cyber)\n",
		len(seen), rep.WeakPrimFNCount, rep.CrossClassConfCount, rep.BenignFPBoundaryCount, len(topClusters))

	// Batch 8 clusters per request to deepseek-flash-cyber
	if llm != nil && len(topClusters) > 0 {
		for i := 0; i < len(topClusters); i += 8 {
			end := i + 8
			if end > len(topClusters) {
				end = len(topClusters)
			}
			uJSON, _ := json.Marshal(topClusters[i:end])
			arrBytes, err := llm.callChatJSON(miningSystemPrompt, uJSON)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  [warn] mine batch %d err: %v\n", i/8, err)
				continue
			}
			verdicts := parseJSONObjectsFallback[llmClusterVerdict](arrBytes)
			byKey := make(map[string]llmClusterVerdict, len(verdicts))
			for _, v := range verdicts {
				byKey[v.ClusterKey] = v
			}
			for j := i; j < end; j++ {
				if v, ok := byKey[topClusters[j].ClusterKey]; ok {
					topClusters[j].DSRootCause = v.DSRootCause
					topClusters[j].DSRuleUpgrade = v.DSRuleUpgrade
				}
			}
		}
	}

	rep.Clusters = topClusters
	outPath := filepath.Join(cacheDir, "blindspot_mining_report.json")
	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.WriteFile(outPath, b, 0644)
	fmt.Printf("[mine] Saved blind-spot & FP root-cause report -> %s\n", outPath)
	return rep, nil
}

// AuditWildTrainOnly evaluates ONLY split=="wild_train" (never wild_holdout) to diagnose
// exact cross-class confusions, remaining false negatives, and benign false positives during dev.
func AuditWildTrainOnly(repoRoot, modelPath string) error {
	var pm *secvec.Model
	var err error
	if modelPath != "" {
		pm, err = secvec.LoadModel(modelPath)
	} else {
		pm, err = secvec.DefaultPayloadModel()
	}
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(repoRoot, "examples", "datasets", "wild_github_benchmark.jsonl"))
	if err != nil {
		return err
	}
	defer f.Close()

	confCounts := make(map[string]int)
	confEx := make(map[string][]string)
	fnByCls := make(map[string][]string)
	var benFPs []string

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var r struct {
			ID       string `json:"id"`
			Split    string `json:"split"`
			Genre    string `json:"genre"`
			Label    string `json:"label"`
			IsNeedle bool   `json:"is_needle"`
			Source   string `json:"source"`
			Payload  string `json:"payload"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.Split != "wild_train" || r.Payload == "" {
			continue
		}
		meta := secvec.LookupClassMeta(r.Label)
		v := secvec.EmbedPayload2xString(r.Payload)
		pred := pm.Predict2x(v)
		sig := activeSignalSummary(&v, pred)
		prev := strings.ReplaceAll(strings.ReplaceAll(r.Payload, "\n", "\\n"), "\r", "\\r")
		if len(prev) > 88 {
			prev = prev[:54] + " ... " + prev[len(prev)-28:]
		}
		if !meta.IsAttack {
			if pred.IsAttack {
				benFPs = append(benFPs, fmt.Sprintf("[%s|%s] %s len=%d -> %s | %q (%s)", r.Genre, r.Label, r.ID, len(r.Payload), sig, prev, r.Source))
			}
			continue
		}
		if pred.IsAttack {
			if pred.Label != r.Label {
				pair := r.Label + " -> " + pred.Label
				confCounts[pair]++
				if len(confEx[pair]) < 4 {
					confEx[pair] = append(confEx[pair], fmt.Sprintf("  %s [%s] %s | %q", r.ID, r.Source, sig, prev))
				}
			}
		} else if !r.IsNeedle {
			fnByCls[r.Label] = append(fnByCls[r.Label], fmt.Sprintf("  %s (len=%d) [%s] %s | %q", r.ID, len(r.Payload), r.Source, sig, prev))
		}
	}

	fmt.Printf("=== wild_train Benign FPs (%d) ===\n", len(benFPs))
	for _, s := range benFPs {
		fmt.Println(" ", s)
	}
	type kv struct {
		k string
		n int
	}
	var pairs []kv
	for k, n := range confCounts {
		pairs = append(pairs, kv{k, n})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].n > pairs[j].n })
	fmt.Printf("\n=== wild_train Cross-Class Confusions ===\n")
	for _, p := range pairs {
		if p.n < 2 {
			continue
		}
		fmt.Printf("[%3d] %s\n", p.n, p.k)
		for _, ex := range confEx[p.k] {
			fmt.Println(ex)
		}
	}
	fmt.Printf("\n=== wild_train Remaining Non-Needle FNs ===\n")
	var clsKeys []string
	for k := range fnByCls {
		clsKeys = append(clsKeys, k)
	}
	sort.Strings(clsKeys)
	for _, k := range clsKeys {
		list := fnByCls[k]
		fmt.Printf("[%s: %d FNs]\n", k, len(list))
		for i := 0; i < len(list) && i < 18; i++ {
			fmt.Println(list[i])
		}
	}
	return nil
}
