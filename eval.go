package secvec

import (
	"fmt"
	"sort"
	"strings"
)

// ClassMetrics holds precision, recall, and F1 on a holdout evaluation split for one class.
type ClassMetrics struct {
	Label     string  `json:"label"`
	IsAttack  bool    `json:"is_attack"`
	Support   int     `json:"support"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

// ConfusionPair records a frequent (TrueLabel -> PredLabel) confusion on an evaluation split.
type ConfusionPair struct {
	TrueLabel string `json:"true_label"`
	PredLabel string `json:"pred_label"`
	Count     int    `json:"count"`
}

// EvalReport summarizes holdout classification accuracy, Macro-F1, and Benign / Hard-Negative FPR.
type EvalReport struct {
	TotalSamples     int             `json:"total_samples"`
	OverallAccuracy  float64         `json:"overall_accuracy"`
	AllMacroF1       float64         `json:"all_macro_f1"`
	AttackMacroF1    float64         `json:"attack_macro_f1"`
	AttackMacroPrec  float64         `json:"attack_macro_precision"`
	AttackMacroRec   float64         `json:"attack_macro_recall"`
	AttackTotal      int             `json:"attack_total"`
	AttackDetected   int             `json:"attack_detected"`
	AttackRecall     float64         `json:"attack_recall"`      // Binary detection, regardless of predicted family.
	AttackBrierScore float64         `json:"attack_brier_score"` // Mean squared error of the final AttackProb.
	BenignTotal      int             `json:"benign_total"`
	BenignFP         int             `json:"benign_fp"`
	BenignFPR        float64         `json:"benign_fpr"`
	HardNegTotal     int             `json:"hard_neg_total"`
	HardNegFP        int             `json:"hard_neg_fp"`
	HardNegFPR       float64         `json:"hard_neg_fpr"`
	PerClass         []ClassMetrics  `json:"per_class"`
	TopConfusions    []ConfusionPair `json:"top_confusions"`
}

// Evaluate compares exact family predictions, binary verdicts and final attack probabilities on the same samples.
func Evaluate(m *Model, evalSet []Sample) EvalReport { return evaluateInputs(m, evalSet, true) }

// EvaluateVectors uses the same examples and metrics without the raw lexical channel.
func EvaluateVectors(m *Model, evalSet []Sample) EvalReport { return evaluateInputs(m, evalSet, false) }

func evaluateInputs(m *Model, evalSet []Sample, withPayload bool) EvalReport {
	var rep EvalReport
	if m == nil || len(evalSet) == 0 {
		return rep
	}
	rep.TotalSamples = len(evalSet)

	labelsMap := make(map[string]bool)
	isAtkMap := make(map[string]bool)
	for _, c := range m.Classes {
		labelsMap[c.Meta.Name] = true
		isAtkMap[c.Meta.Name] = c.Meta.IsAttack
	}
	for _, s := range evalSet {
		labelsMap[s.Label] = true
		if _, ok := isAtkMap[s.Label]; !ok {
			isAtkMap[s.Label] = LookupClassMeta(s.Label).IsAttack
		}
	}

	tp := make(map[string]int)
	fp := make(map[string]int)
	fn := make(map[string]int)
	support := make(map[string]int)
	confMap := make(map[[2]string]int)

	correct := 0
	for i := range evalSet {
		s := &evalSet[i]
		raw := s.RawPayload
		if !withPayload {
			raw = nil
		}
		pred := m.predictWithPayload(s.inputVector(), raw, false, true)

		trueAtk := isAtkMap[s.Label]
		support[s.Label]++
		if pred.Label == s.Label {
			correct++
			tp[s.Label]++
		} else {
			fn[s.Label]++
			fp[pred.Label]++
			confMap[[2]string{s.Label, pred.Label}]++
		}

		residual := float64(pred.AttackProb)
		if trueAtk {
			residual--
			rep.AttackTotal++
			if pred.IsAttack {
				rep.AttackDetected++
			}
		} else {
			rep.BenignTotal++
			if pred.IsAttack {
				rep.BenignFP++
			}
			if s.IsHardNegative {
				rep.HardNegTotal++
				if pred.IsAttack {
					rep.HardNegFP++
				}
			}
		}
		rep.AttackBrierScore += residual * residual
	}

	rep.OverallAccuracy = float64(correct) / float64(len(evalSet))
	rep.AttackBrierScore /= float64(rep.TotalSamples)
	if rep.AttackTotal > 0 {
		rep.AttackRecall = float64(rep.AttackDetected) / float64(rep.AttackTotal)
	}
	if rep.BenignTotal > 0 {
		rep.BenignFPR = float64(rep.BenignFP) / float64(rep.BenignTotal)
	}
	if rep.HardNegTotal > 0 {
		rep.HardNegFPR = float64(rep.HardNegFP) / float64(rep.HardNegTotal)
	}

	labels := make([]string, 0, len(labelsMap))
	for l := range labelsMap {
		if support[l] > 0 {
			labels = append(labels, l)
		}
	}
	sort.Strings(labels)

	var sumAllF1, sumAtkF1, sumAtkP, sumAtkR float64
	atkCount := 0
	for _, l := range labels {
		tpi, fpi, fni := tp[l], fp[l], fn[l]
		var p, r, f1 float64
		if tpi+fpi > 0 {
			p = float64(tpi) / float64(tpi+fpi)
		}
		if tpi+fni > 0 {
			r = float64(tpi) / float64(tpi+fni)
		}
		if p+r > 0 {
			f1 = 2 * p * r / (p + r)
		}
		cm := ClassMetrics{
			Label:     l,
			IsAttack:  isAtkMap[l],
			Support:   support[l],
			TP:        tpi,
			FP:        fpi,
			FN:        fni,
			Precision: p,
			Recall:    r,
			F1:        f1,
		}
		rep.PerClass = append(rep.PerClass, cm)
		sumAllF1 += f1
		if cm.IsAttack {
			sumAtkF1 += f1
			sumAtkP += p
			sumAtkR += r
			atkCount++
		}
	}
	if len(labels) > 0 {
		rep.AllMacroF1 = sumAllF1 / float64(len(labels))
	}
	if atkCount > 0 {
		rep.AttackMacroF1 = sumAtkF1 / float64(atkCount)
		rep.AttackMacroPrec = sumAtkP / float64(atkCount)
		rep.AttackMacroRec = sumAtkR / float64(atkCount)
	}

	for pair, cnt := range confMap {
		rep.TopConfusions = append(rep.TopConfusions, ConfusionPair{
			TrueLabel: pair[0],
			PredLabel: pair[1],
			Count:     cnt,
		})
	}
	sort.Slice(rep.TopConfusions, func(i, j int) bool {
		if rep.TopConfusions[i].Count != rep.TopConfusions[j].Count {
			return rep.TopConfusions[i].Count > rep.TopConfusions[j].Count
		}
		return rep.TopConfusions[i].TrueLabel < rep.TopConfusions[j].TrueLabel
	})
	if len(rep.TopConfusions) > 12 {
		rep.TopConfusions = rep.TopConfusions[:12]
	}
	return rep
}

// FormatTable renders a concise human-readable summary of an EvalReport.
func (r EvalReport) FormatTable(title string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== %s (N=%d) ===\n", title, r.TotalSamples)
	fmt.Fprintf(&b, "Overall Acc: %.2f%% | All Macro-F1: %.4f | Attack Macro-F1: %.4f (P=%.4f R=%.4f)\n",
		r.OverallAccuracy*100, r.AllMacroF1, r.AttackMacroF1, r.AttackMacroPrec, r.AttackMacroRec)
	fmt.Fprintf(&b, "Binary attack recall: %.2f%% (%d/%d) | Attack Brier score: %.6f\n",
		r.AttackRecall*100, r.AttackDetected, r.AttackTotal, r.AttackBrierScore)
	fmt.Fprintf(&b, "Benign FPR : %.2f%% (%d/%d) | Hard-Negative FPR: %.2f%% (%d/%d)\n",
		r.BenignFPR*100, r.BenignFP, r.BenignTotal, r.HardNegFPR*100, r.HardNegFP, r.HardNegTotal)
	if len(r.TopConfusions) > 0 {
		b.WriteString("Top Confusions: ")
		limit := minInt(6, len(r.TopConfusions))
		for i := 0; i < limit; i++ {
			c := r.TopConfusions[i]
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%s->%s(%d)", c.TrueLabel, c.PredLabel, c.Count)
		}
		b.WriteByte('\n')
	}
	return b.String()
}
