// Example 04 audits secvec's DefaultPayloadModel against a multi-repository
// wild GitHub & CVE benchmark (SecLists, PayloadsAllTheThings, Log4j WAF bypass,
// and nuclei-templates CVEs), reporting per-family Attack Detection Recall,
// Exact Family Accuracy, Benign FPR, and a detailed breakdown of missed samples
// (False Negatives) to expose real-world detection blind spots honestly.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yaklang/secvec"
)

type wildRecord struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Genre          string `json:"genre"`
	Split          string `json:"split"`
	IsHardNegative bool   `json:"is_hard_negative"`
	IsNeedle       bool   `json:"is_needle"`
	NeedleStart    int    `json:"needle_start"`
	NeedleEnd      int    `json:"needle_end"`
	DocBytes       int    `json:"doc_bytes"`
	Source         string `json:"source"`
	Payload        string `json:"payload"`
}

type classAudit struct {
	Label      string
	Total      int
	Detected   int // Predicted IsAttack == true
	ExactClass int // Predicted Label == True Label
	Missed     []missedItem
}

type missedItem struct {
	ID       string
	Source   string
	PredCls  string
	PredConf float32
	Length   int
	Reason   string
	Preview  string
}

func locateDataset(rel string) string {
	for _, cand := range []string{
		filepath.Join("examples", "datasets", rel),
		filepath.Join("datasets", rel),
		filepath.Join("..", "datasets", rel),
	} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return filepath.Join("examples", "datasets", rel)
}

func sanitizePreview(s string) string {
	r := strings.NewReplacer("\r", "\\r", "\n", "\\n", "\t", "\\t")
	clean := r.Replace(s)
	if len(clean) > 56 {
		return clean[:28] + " ... " + clean[len(clean)-20:]
	}
	return clean
}

func classifyMissReason(trueLabel, payload string, vec secvec.PVec2x) string {
	p := strings.TrimSpace(payload)
	var maxPrim float32
	for d := 24; d < 40; d++ {
		if vec[d] > maxPrim {
			maxPrim = vec[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if vec[d] > maxPrim {
			maxPrim = vec[d]
		}
	}
	for d := 84; d <= 87; d++ {
		if vec[d] > maxPrim {
			maxPrim = vec[d]
		}
	}
	switch {
	case len(p) <= 7:
		return "极短单字符/微探针 (<=7B, 缺乏语义上下文)"
	case vec[secvec.Dim2xSuppressMinifiedJS] > 0.5 || vec[secvec.Dim2xSuppressSourceCode] > 0.5:
		return "前端压缩混淆 JS / 工程源代码抑制器触发 (配平 AST 结构无攻击载荷)"
	case vec[secvec.Dim2xSuppressProse] > 0.5 || vec[secvec.Dim2xSuppressArticleHTML] > 0.5:
		return "自然语言/技术文章/富文本 HTML 抑制器触发 (无代码逃逸符的散文或文档)"
	case vec[secvec.Dim2xSuppressSafeURI] > 0.5:
		return "外观等同标准公网 URL/路径 (无 ../、内网 IP 或 @ 欺骗符)"
	case vec[secvec.Dim2xSuppressCleanStruct] > 0.5:
		return "配平结构化 JSON/正则抑制器触发 (缺乏已知危险操作符)"
	case maxPrim < 0.10 && (vec[secvec.DimURIPathLike] > 0.65 || strings.HasPrefix(p, "/")):
		return "纯字典路径/文件名枚举 (无 ../ 穿越且非内置高敏文件锚点)"
	case maxPrim < 0.10:
		return "无已知原语命中 (非常规语法变形 / 罕见引擎函数 / 纯模糊字典词)"
	default:
		return "原语弱激活但在多类边界竞争中落入正常形态锚点"
	}
}

func main() {
	splitFlag := flag.String("split", "all", "Filter split: all | wild_train | wild_holdout")
	maxShow := flag.Int("show", 3, "Max missed examples to display per category")
	decisions := flag.Bool("decisions-json", false, "Report classifier and document decisions separately as JSON, without payloads")
	modelPath := flag.String("model", "", "Payload .svmodel to audit (default: embedded model)")
	dataPath := flag.String("dataset", locateDataset("wild_github_benchmark.jsonl"), "Labeled payload JSONL to evaluate")
	flag.Parse()

	var pm *secvec.Model
	var err error
	if *modelPath == "" {
		pm, err = secvec.DefaultPayloadModel()
	} else {
		pm, err = secvec.LoadModel(*modelPath)
	}
	if err != nil {
		panic(err)
	}

	if pm.Space != secvec.SpacePayload {
		panic("wild payload evaluation requires a payload model")
	}
	f, err := os.Open(*dataPath)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	byClass := make(map[string]*classAudit)
	benByClass := make(map[string]*classAudit)
	benByGenre := make(map[string]*classAudit)
	reasonCounts := make(map[string]int)
	totalAtk, detectedAtk, exactAtk := 0, 0, 0
	totalBen, fpBen := 0, 0
	needleTotal, needleDetected, needleLocalized := 0, 0, 0

	classes := make(map[string]secvec.ClassMeta)
	for _, label := range append(secvec.AllAttackPayloadClasses(), secvec.AllBenignPayloadClasses()...) {
		classes[label] = secvec.LookupClassMeta(label)
	}
	for _, class := range pm.Classes {
		classes[class.Meta.Name] = class.Meta
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var audit decisionAudit
	digest := sha256.New()
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec wildRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			panic(err)
		}
		if *splitFlag != "all" && rec.Split != *splitFlag {
			continue
		}

		meta, ok := classes[rec.Label]
		if !ok || strings.TrimSpace(rec.Payload) == "" {
			panic(fmt.Sprintf("invalid payload or label %q in %s (record %s)", rec.Label, *dataPath, rec.ID))
		}
		raw := []byte(rec.Payload)
		pred := pm.PredictPayload2x(raw)
		if *decisions {
			doc, err := pm.DetectPayload(raw)
			if err != nil {
				panic(err)
			}
			if err := audit.observe(rec, meta.IsAttack, pred, doc); err != nil {
				panic(err)
			}
			digest.Write(line)
			digest.Write([]byte{'\n'})
			continue
		}

		if !meta.IsAttack {
			totalBen++
			bca, ok := benByClass[meta.Name]
			if !ok {
				bca = &classAudit{Label: meta.Name}
				benByClass[meta.Name] = bca
			}
			bca.Total++
			gName := rec.Genre
			if gName == "" {
				gName = "other"
			}
			bga, ok := benByGenre[gName]
			if !ok {
				bga = &classAudit{Label: gName}
				benByGenre[gName] = bga
			}
			bga.Total++
			if pred.IsAttack {
				fpBen++
				bca.Detected++
				bga.Detected++
				item := missedItem{
					ID:       rec.ID,
					Source:   rec.Source,
					PredCls:  pred.Label,
					PredConf: pred.Confidence,
					Length:   len(rec.Payload),
					Preview:  sanitizePreview(rec.Payload),
				}
				bca.Missed = append(bca.Missed, item)
				bga.Missed = append(bga.Missed, item)
			}
			continue
		}

		if rec.IsNeedle {
			needleTotal++
			if pred.IsAttack {
				needleDetected++
			}
			docRep := secvec.AnalyzeDocument([]byte(rec.Payload), secvec.SensitivityBalanced)
			for _, fd := range docRep.Findings {
				// Overlap between localized segment/window [fd.ByteStart, fd.ByteEnd) and ground-truth [NeedleStart, NeedleEnd)
				if overlapsNeedle(rec, fd.ByteStart, fd.ByteEnd) {
					needleLocalized++
					break
				}
			}
		}

		ca, ok := byClass[rec.Label]
		if !ok {
			ca = &classAudit{Label: rec.Label}
			byClass[rec.Label] = ca
		}
		ca.Total++
		totalAtk++

		if pred.IsAttack {
			ca.Detected++
			detectedAtk++
			if pred.Label == rec.Label {
				ca.ExactClass++
				exactAtk++
			}
		} else {
			reason := classifyMissReason(rec.Label, rec.Payload, secvec.EmbedPayload2xString(rec.Payload))
			reasonCounts[reason]++
			ca.Missed = append(ca.Missed, missedItem{
				ID:       rec.ID,
				Source:   rec.Source,
				PredCls:  pred.Label,
				PredConf: pred.Confidence,
				Length:   len(rec.Payload),
				Reason:   reason,
				Preview:  sanitizePreview(rec.Payload),
			})
		}
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}
	if *decisions {
		if audit.Attacks+audit.Benign == 0 {
			panic("no samples selected for decision audit")
		}
		audit.Split = *splitFlag
		audit.SHA256 = fmt.Sprintf("%x", digest.Sum(nil))
		if err := json.NewEncoder(os.Stdout).Encode(audit); err != nil {
			panic(err)
		}
		return
	}

	labels := make([]string, 0, len(byClass))
	for k := range byClass {
		labels = append(labels, k)
	}
	sort.Strings(labels)

	detRate := 0.0
	missRate := 0.0
	exactRate := 0.0
	if totalAtk > 0 {
		detRate = float64(detectedAtk) * 100 / float64(totalAtk)
		missRate = float64(totalAtk-detectedAtk) * 100 / float64(totalAtk)
		exactRate = float64(exactAtk) * 100 / float64(totalAtk)
	}
	fpRate := 0.0
	if totalBen > 0 {
		fpRate = float64(fpBen) * 100 / float64(totalBen)
	}

	if totalAtk+totalBen == 0 {
		panic(fmt.Sprintf("no records in %s with split %q", *dataPath, *splitFlag))
	}
	fmt.Printf("=== secvec Corpus Audit (%s, split=%s) ===\n", filepath.Base(*dataPath), *splitFlag)
	fmt.Printf("Attack Vectors : %d | Detected(IsAttack)=%d (%.2f%%) | Missed(FN)=%d (%.2f%%) | Exact Family=%d (%.2f%%)\n",
		totalAtk, detectedAtk, detRate, totalAtk-detectedAtk, missRate, exactAtk, exactRate)
	if totalBen > 0 {
		fmt.Printf("Wild Benign    : %d | False Positives=%d (%.2f%%)\n", totalBen, fpBen, fpRate)
		benLabels := make([]string, 0, len(benByClass))
		for k := range benByClass {
			benLabels = append(benLabels, k)
		}
		sort.Strings(benLabels)
		fmt.Println("\n--- Per-Benign-Category False Positive Audit (Minified JS / Source Code / Articles / Structs) ---")
		fmt.Printf("%-20s | %6s | %9s | %10s\n", "Benign Category", "Total", "FalsePos", "FPR%")
		fmt.Println(strings.Repeat("-", 56))
		for _, bl := range benLabels {
			bca := benByClass[bl]
			bFPR := float64(bca.Detected) * 100 / float64(bca.Total)
			fmt.Printf("%-20s | %6d | %9d | %9.2f%%\n", bca.Label, bca.Total, bca.Detected, bFPR)
			for i := 0; i < len(bca.Missed) && i < *maxShow; i++ {
				m := bca.Missed[i]
				fmt.Printf("    [FP] (%s | len=%d | pred=%s@%.2f) source=%s | preview=%q\n",
					m.ID, m.Length, m.PredCls, m.PredConf, m.Source, m.Preview)
			}
		}

		gLabels := make([]string, 0, len(benByGenre))
		for k := range benByGenre {
			gLabels = append(gLabels, k)
		}
		sort.Strings(gLabels)
		fmt.Println("\n--- Per-Genre False Positive Audit (.min.js / Source Code / Tech Articles with Fenced PoCs) ---")
		fmt.Printf("%-20s | %6s | %9s | %10s\n", "Benign Genre", "Total", "FalsePos", "FPR%")
		fmt.Println(strings.Repeat("-", 56))
		hardTriadTotal, hardTriadFP := 0, 0
		for _, gl := range gLabels {
			bga := benByGenre[gl]
			gFPR := float64(bga.Detected) * 100 / float64(bga.Total)
			fmt.Printf("%-20s | %6d | %9d | %9.2f%%\n", bga.Label, bga.Total, bga.Detected, gFPR)
			if gl == "minified_js" || gl == "source_code" || gl == "tech_article" {
				hardTriadTotal += bga.Total
				hardTriadFP += bga.Detected
			}
		}
		if hardTriadTotal > 0 {
			fmt.Printf(">> Hard-Triad Combined (.min.js + source_code + tech_article): %d / %d FP (%.2f%%)\n",
				hardTriadFP, hardTriadTotal, float64(hardTriadFP)*100/float64(hardTriadTotal))
		}
	}

	if needleTotal > 0 {
		fmt.Printf("\n--- Long-Doc Needle-in-a-Haystack Audit (5KB ~ 48KB Unfenced Middle/Back Injections) ---\n")
		fmt.Printf("Needles Total=%d | Threat Detected=%d (%.2f%%) | Byte-Offset Localized=%d (%.2f%%)\n",
			needleTotal, needleDetected, float64(needleDetected)*100/float64(needleTotal),
			needleLocalized, float64(needleLocalized)*100/float64(needleTotal))
	}

	fmt.Println("\n--- Per-Category Detection & Miss Breakdown ---")
	fmt.Printf("%-20s | %6s | %9s | %8s | %10s | %10s\n",
		"Attack Category", "Total", "Detected", "Missed", "ThreatRec%", "ExactFam%")
	fmt.Println(strings.Repeat("-", 78))
	for _, l := range labels {
		ca := byClass[l]
		recPct := float64(ca.Detected) * 100 / float64(ca.Total)
		exPct := float64(ca.ExactClass) * 100 / float64(ca.Total)
		fmt.Printf("%-20s | %6d | %9d | %8d | %9.2f%% | %9.2f%%\n",
			ca.Label, ca.Total, ca.Detected, len(ca.Missed), recPct, exPct)
	}

	fmt.Println("\n--- Root-Cause Distribution of Missed Payloads (False Negatives) ---")
	type rcPair struct {
		reason string
		count  int
	}
	var rcs []rcPair
	for r, c := range reasonCounts {
		rcs = append(rcs, rcPair{r, c})
	}
	sort.Slice(rcs, func(i, j int) bool { return rcs[i].count > rcs[j].count })
	for _, rc := range rcs {
		fmt.Printf("  [%3d 条漏报] %s\n", rc.count, rc.reason)
	}

	fmt.Println("\n--- Sample Missed Payloads by Category ---")
	for _, l := range labels {
		ca := byClass[l]
		if len(ca.Missed) == 0 {
			continue
		}
		fmt.Printf("\n[%s] 漏报 %d / %d 条:\n", ca.Label, len(ca.Missed), ca.Total)
		limit := *maxShow
		if len(ca.Missed) < limit {
			limit = len(ca.Missed)
		}
		for i := 0; i < limit; i++ {
			m := ca.Missed[i]
			fmt.Printf("  - (%s | len=%d | pred=%s@%.2f) [%s]\n    source=%s | preview=%q\n",
				m.ID, m.Length, m.PredCls, m.PredConf, m.Reason, m.Source, m.Preview)
		}
	}
}
