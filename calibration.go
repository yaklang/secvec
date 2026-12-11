package secvec

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
)

func calibrationSampleWeight(s *Sample) (float64, error) {
	if s == nil || s.Weight <= 0 {
		return 1.0, nil
	}
	w := float64(s.Weight)
	if math.IsNaN(w) || math.IsInf(w, 0) {
		return 0, errors.New("secvec: non-finite sample calibration weight")
	}
	return w, nil
}

// CalibrateAttackTemperature returns a copy whose neural temperature is selected by grid search on the binary
// Brier score on labeled validation examples. Predictions include the prototype mixture
// and the open-set decision. Supply a separate calibration set with both attack and benign
// traffic in proportions representative of deployment. Keep final evaluation data separate.
func (m *Model) CalibrateAttackTemperature(validation []Sample) (*Model, error) {
	if m == nil || (m.DeepV3 == nil && m.MLP == nil) {
		return nil, errors.New("secvec: temperature calibration requires a neural head")
	}
	attack := make(map[string]bool, len(m.Classes))
	for _, class := range m.Classes {
		attack[class.Meta.Name] = class.Meta.IsAttack
	}
	targets := make([]float64, len(validation))
	weights := make([]float64, len(validation))
	positives := 0
	for i := range validation {
		isAttack, ok := attack[validation[i].Label]
		if !ok {
			return nil, fmt.Errorf("secvec: unknown calibration label %q at sample %d", validation[i].Label, i)
		}
		w, err := calibrationSampleWeight(&validation[i])
		if err != nil {
			return nil, fmt.Errorf("%w at sample %d", err, i)
		}
		weights[i] = w
		v := validation[i].inputVector()
		for _, value := range v[:minInt(m.effectiveDim(), len(v))] {
			if math.IsNaN(float64(value)) || math.IsInf(float64(value), 0) {
				return nil, fmt.Errorf("secvec: non-finite calibration input at sample %d", i)
			}
		}
		if isAttack {
			positives++
			targets[i] = 1
		}
	}
	if positives == 0 || positives == len(validation) {
		return nil, errors.New("secvec: calibration needs attack and benign samples")
	}

	// The C inference slab captures the temperature. Build a private slab for each
	// candidate so scoring follows the same path as the returned model.
	loss := func(model *Model) float64 {
		var sum float64
		for i := range validation {
			p := model.predictWithPayload(validation[i].inputVector(), validation[i].RawPayload, false, true)
			residual := float64(p.AttackProb) - targets[i]
			sum += weights[i] * residual * residual
		}
		return sum
	}
	probe := *m
	bestTemp, bestLoss := m.MLPTemp, loss(m)
	if math.IsNaN(bestLoss) || math.IsInf(bestLoss, 0) {
		return nil, errors.New("secvec: non-finite calibration score")
	}
	for _, temp := range [...]float32{0.35, 0.5, 0.65, 0.8, 1.0, 1.25, 1.6, 2.0, 2.5, 3.2, 4.0} {
		if temp == m.MLPTemp {
			continue
		}
		probe.MLPTemp = temp
		probe.cFast = buildCFastModel(&probe)
		if score := loss(&probe); score < bestLoss {
			bestLoss, bestTemp = score, temp
		}
	}
	probe.MLPTemp = bestTemp
	return probe.Clone(), nil
}

// CalibrateNeymanPearsonBiases returns a copy whose per-class pre-temperature logit biases
// are coordinate-tuned on a separate labeled validation set to maximize exact CWE classification
// and long-tail attack recall subject to a strict Neyman-Pearson constraint:
//   - Zero added false positives on benign samples (benignFP <= baseline)
//   - Zero added false positives on hard-negative samples (hardNegFP <= baseline)
//   - Zero added benign near-cliff samples (AttackProb >= 0.44 <= baseline)
//
// The calibrated biases are folded directly into the zero-allocation C99 / Pure-Go inference slab
// so runtime latency and memory footprint have zero added per-call overhead.
func (m *Model) CalibrateNeymanPearsonBiases(validation []Sample) (*Model, error) {
	if m == nil || (m.DeepV3 == nil && m.MLP == nil) {
		return nil, errors.New("secvec: Neyman-Pearson bias calibration requires a neural head")
	}
	numC := len(m.Classes)
	mlpOut := 0
	if m.DeepV3 != nil {
		mlpOut = minInt(numC, m.DeepV3.OutClasses)
	} else if m.MLP != nil {
		mlpOut = minInt(numC, m.MLP.OutClasses)
	}
	if mlpOut < 2 {
		return nil, errors.New("secvec: model requires at least 2 neural output classes")
	}

	labelIdx := make(map[string]int, numC)
	isAttackCls := make([]bool, numC)
	for i, class := range m.Classes {
		labelIdx[class.Meta.Name] = i
		isAttackCls[i] = class.Meta.IsAttack
	}

	N := len(validation)
	D := m.effectiveDim()
	trueCls := make([]int, N)
	isAtk := make([]bool, N)
	isHardNeg := make([]bool, N)
	weights := make([]float64, N)
	vecs := make([][]float32, N)
	positives := 0
	for i := range validation {
		cid, ok := labelIdx[validation[i].Label]
		if !ok {
			return nil, fmt.Errorf("secvec: unknown calibration label %q at sample %d", validation[i].Label, i)
		}
		w, err := calibrationSampleWeight(&validation[i])
		if err != nil {
			return nil, fmt.Errorf("%w at sample %d", err, i)
		}
		weights[i] = w
		v := validation[i].inputVector()
		for _, value := range v[:minInt(D, len(v))] {
			if math.IsNaN(float64(value)) || math.IsInf(float64(value), 0) {
				return nil, fmt.Errorf("secvec: non-finite calibration input at sample %d", i)
			}
		}
		trueCls[i] = cid
		isAtk[i] = isAttackCls[cid]
		isHardNeg[i] = !isAtk[i] && validation[i].IsHardNegative
		vecs[i] = v
		if isAtk[i] {
			positives++
		}
	}
	if positives == 0 || positives == N {
		return nil, errors.New("secvec: calibration needs attack and benign samples")
	}

	out := m.Clone()
	if out.TreeV3 == nil {
		out.TreeV3 = &obliviousForestV3{
			OutClasses: mlpOut,
			ClassBias:  make([]float32, mlpOut),
		}
	} else {
		if out.TreeV3.OutClasses <= 0 {
			out.TreeV3.OutClasses = mlpOut
		}
		if len(out.TreeV3.ClassBias) < out.TreeV3.OutClasses {
			cb := make([]float32, out.TreeV3.OutClasses)
			copy(cb, out.TreeV3.ClassBias)
			out.TreeV3.ClassBias = cb
		}
	}
	baseBias := append([]float32(nil), out.TreeV3.ClassBias[:mlpOut]...)

	type npMetrics struct {
		benignFP  int
		hardNegFP int
		nearCliff int
		atkTP     int
		exactTP   int
		wAtkTP    float64
		wExactTP  float64
		brier     float64
	}

	nw := runtime.NumCPU()
	if nw > 8 {
		nw = 8
	}
	if nw < 1 || N < 256 {
		nw = 1
	}

	evalModel := func(cand *Model) npMetrics {
		if nw == 1 {
			var st npMetrics
			for i := 0; i < N; i++ {
				p := cand.predictWithPayload(vecs[i], validation[i].RawPayload, false, true)
				w := weights[i]
				tgt := 0.0
				if isAtk[i] {
					tgt = 1.0
					if p.IsAttack {
						st.atkTP++
						st.wAtkTP += w
					}
				} else {
					if p.IsAttack {
						st.benignFP++
						if isHardNeg[i] {
							st.hardNegFP++
						}
					}
					if p.AttackProb >= 0.44 {
						st.nearCliff++
					}
				}
				if p.Label == m.Classes[trueCls[i]].Meta.Name {
					st.exactTP++
					st.wExactTP += w
				}
				res := float64(p.AttackProb) - tgt
				st.brier += w * res * res
			}
			return st
		}
		partials := make([]npMetrics, nw)
		var wg sync.WaitGroup
		wg.Add(nw)
		for w := 0; w < nw; w++ {
			s0 := (w * N) / nw
			s1 := ((w + 1) * N) / nw
			go func(wi, a, b int) {
				defer wg.Done()
				var st npMetrics
				for i := a; i < b; i++ {
					p := cand.predictWithPayload(vecs[i], validation[i].RawPayload, false, true)
					sw := weights[i]
					tgt := 0.0
					if isAtk[i] {
						tgt = 1.0
						if p.IsAttack {
							st.atkTP++
							st.wAtkTP += sw
						}
					} else {
						if p.IsAttack {
							st.benignFP++
							if isHardNeg[i] {
								st.hardNegFP++
							}
						}
						if p.AttackProb >= 0.44 {
							st.nearCliff++
						}
					}
					if p.Label == m.Classes[trueCls[i]].Meta.Name {
						st.exactTP++
						st.wExactTP += sw
					}
					res := float64(p.AttackProb) - tgt
					st.brier += sw * res * res
				}
				partials[wi] = st
			}(w, s0, s1)
		}
		wg.Wait()
		var tot npMetrics
		for w := 0; w < nw; w++ {
			tot.benignFP += partials[w].benignFP
			tot.hardNegFP += partials[w].hardNegFP
			tot.nearCliff += partials[w].nearCliff
			tot.atkTP += partials[w].atkTP
			tot.exactTP += partials[w].exactTP
			tot.wAtkTP += partials[w].wAtkTP
			tot.wExactTP += partials[w].wExactTP
			tot.brier += partials[w].brier
		}
		return tot
	}

	out.cFast = buildCFastModel(out)
	anchor := evalModel(out)
	bestMetrics := anchor

	clsSupport := make([]int, numC)
	for i := 0; i < N; i++ {
		clsSupport[trueCls[i]]++
	}

	utility := func(st npMetrics, bias []float32) float64 {
		var l2 float64
		for c := 0; c < mlpOut; c++ {
			d := float64(bias[c] - baseBias[c])
			l2 += d * d
		}
		return -float64(st.benignFP)*500.0 - float64(st.hardNegFP)*500.0 -
			float64(st.nearCliff)*2.0 + st.wAtkTP*2.2 +
			st.wExactTP*1.5 - st.brier*0.20 - l2*0.45
	}
	bestUtil := utility(bestMetrics, out.TreeV3.ClassBias)

	deltas := [...]float32{-0.20, -0.14, -0.08, -0.04, 0.04, 0.08, 0.14, 0.20, 0.26}
	const maxAbsDelta = float32(0.28)

	// Step 1: Optional shared benign barrier shift (shifts all benign classes uniformly so relative
	// intra-benign ordering — e.g. BenignConfigLog vs BenignCrawlerBot vs BenignRegexRule — stays 100% invariant!).
	bestBenShift := float32(0)
	for _, d := range deltas {
		for c := 0; c < mlpOut; c++ {
			if !isAttackCls[c] {
				out.TreeV3.ClassBias[c] = baseBias[c] + d
			}
		}
		out.cFast = buildCFastModel(out)
		st := evalModel(out)
		if st.benignFP > anchor.benignFP || st.hardNegFP > anchor.hardNegFP || st.nearCliff > anchor.nearCliff {
			continue
		}
		if st.benignFP > bestMetrics.benignFP || st.hardNegFP > bestMetrics.hardNegFP {
			continue
		}
		u := utility(st, out.TreeV3.ClassBias)
		if u > bestUtil+1e-6 {
			bestUtil = u
			bestMetrics = st
			bestBenShift = d
		}
	}
	for c := 0; c < mlpOut; c++ {
		if !isAttackCls[c] {
			out.TreeV3.ClassBias[c] = baseBias[c] + bestBenShift
		}
	}

	// Step 2: Per-class coordinate ascent across Attack/Recon classes with sufficient calibration support,
	// unlocking exact-CWE disambiguation and long-tail recall under strict zero-added-FPR constraints.
	minSupport := 12
	if N < 64 {
		minSupport = 1
	}
	for sweep := 0; sweep < 2; sweep++ {
		changed := false
		for c := 0; c < mlpOut; c++ {
			if !isAttackCls[c] || clsSupport[c] < minSupport {
				continue
			}
			curB := out.TreeV3.ClassBias[c]
			bestB := curB
			for _, d := range deltas {
				candB := curB + d
				shift := candB - baseBias[c]
				if shift < -maxAbsDelta || shift > maxAbsDelta {
					continue
				}
				out.TreeV3.ClassBias[c] = candB
				out.cFast = buildCFastModel(out)
				st := evalModel(out)
				if st.benignFP > anchor.benignFP || st.hardNegFP > anchor.hardNegFP || st.nearCliff > anchor.nearCliff {
					continue
				}
				if st.benignFP > bestMetrics.benignFP || st.hardNegFP > bestMetrics.hardNegFP || st.atkTP < bestMetrics.atkTP {
					continue
				}
				u := utility(st, out.TreeV3.ClassBias)
				if u > bestUtil+1e-6 {
					bestUtil = u
					bestMetrics = st
					bestB = candB
					changed = true
				}
			}
			out.TreeV3.ClassBias[c] = bestB
		}
		if !changed {
			break
		}
	}

	// A 64d prefix has fewer trees and a different logit distribution. Fit
	// its temperature and bias on the same independent calibration sources.
	if out.logitFusion && D > DimPVec {
		prefix, err := out.Downgrade(DimPVec)
		if err != nil {
			return nil, err
		}
		prefix, err = prefix.CalibrateAttackTemperature(validation)
		if err != nil {
			return nil, err
		}
		prefix, err = prefix.CalibrateNeymanPearsonBiases(validation)
		if err != nil {
			return nil, err
		}
		out.prefixTemp = prefix.MLPTemp
		out.prefixBias = append([]float32(nil), prefix.TreeV3.ClassBias...)
	}
	return out.Clone(), nil
}

// CoresetDedupThreshold computes the Margin-Aware Coreset cosine deduplication ceiling for
// large-scale (300k-1M+) corpus ingestion:
//   - High-confidence interior samples use innerCos (default 0.975) to compress redundant templates.
//   - Decision-boundary gray-zone samples (AttackProb in [0.12, 0.88]), multi-primitive competition,
//     or high-suppressor + attack-literal collision zones relax to boundaryCos (default 0.999)
//     to retain high-density support vectors along sharp CWE and hard-negative boundaries.
func CoresetDedupThreshold(pred Prediction, v PVec2x, innerCos, boundaryCos float32) float32 {
	if innerCos <= 0 {
		innerCos = 0.975
	}
	if boundaryCos <= 0 {
		boundaryCos = 0.999
	}
	if boundaryCos < innerCos {
		boundaryCos = innerCos
	}
	if pred.AttackProb >= 0.12 && pred.AttackProb <= 0.88 {
		return boundaryCos
	}
	// Preserve cross-CWE confusion support vectors where total AttackProb is high (>0.88)
	// because probability mass is split across two competing CWE families (e.g. CMDi vs PathTraversal,
	// OpenRedirect vs SSRF, SSTI vs CodeWebShell), leaving top-1 class confidence below 0.82.
	if pred.IsAttack && pred.Confidence < 0.82 {
		return boundaryCos
	}
	if !pred.IsAttack && pred.Confidence < 0.68 {
		return boundaryCos
	}
	if v[Dim2xMultiPrimConfirm] >= 0.25 {
		return boundaryCos
	}
	activePrims := 0
	var maxPrim float32
	for d := DimPrimSQLDML; d <= DimPrimPromptInj; d++ {
		if v[d] > maxPrim {
			maxPrim = v[d]
		}
		if v[d] >= 0.30 {
			activePrims++
		}
	}
	for d := Dim2xSubSQLiUnionStack; d <= Dim2xFormatProtoAnomaly; d++ {
		if v[d] > maxPrim {
			maxPrim = v[d]
		}
		if v[d] >= 0.35 {
			activePrims++
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v[d] > maxPrim {
			maxPrim = v[d]
		}
		if v[d] >= 0.35 {
			activePrims++
		}
	}
	if activePrims >= 2 {
		return boundaryCos
	}
	var maxSupp float32
	for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
		if v[d] > maxSupp {
			maxSupp = v[d]
		}
	}
	if maxPrim >= 0.25 && maxSupp >= 0.25 {
		return boundaryCos
	}
	return innerCos
}

// BalanceSiteCalibrationWeights returns a shallow copy of samples with stratified Sample.Weight
// values so that samples matching siteGroupPrefix contribute exactly siteShare (default 0.30,
// clamped to [0.05, 0.95]) of total calibration mass while the remaining global baseline samples
// contribute (1 - siteShare), normalized so mean weight equals 1.0.
// If either group is empty, all samples receive weight 1.0.
func BalanceSiteCalibrationWeights(samples []Sample, siteGroupPrefix string, siteShare float32) []Sample {
	out := make([]Sample, len(samples))
	copy(out, samples)
	if len(out) == 0 {
		return out
	}
	if siteShare <= 0 {
		siteShare = 0.30
	}
	if siteShare < 0.05 {
		siteShare = 0.05
	}
	if siteShare > 0.95 {
		siteShare = 0.95
	}
	siteCount := 0
	if siteGroupPrefix != "" {
		for i := range out {
			if strings.HasPrefix(out[i].GroupKey, siteGroupPrefix) {
				siteCount++
			}
		}
	}
	globalCount := len(out) - siteCount
	if siteCount == 0 || globalCount == 0 {
		for i := range out {
			out[i].Weight = 1.0
		}
		return out
	}
	total := float32(len(out))
	wSite := (siteShare * total) / float32(siteCount)
	wGlobal := ((1.0 - siteShare) * total) / float32(globalCount)
	for i := range out {
		if strings.HasPrefix(out[i].GroupKey, siteGroupPrefix) {
			out[i].Weight = wSite
		} else {
			out[i].Weight = wGlobal
		}
	}
	return out
}

// TenantCalibrateConfig controls zero-retrain tenant/site calibration on top of an existing
// trained Model (typically 3,000–5,000 bypass-collected tenant samples mixed with global baseline).
type TenantCalibrateConfig struct {
	SiteGroupPrefix    string // GroupKey prefix identifying tenant-local observations (e.g. "tenant_acme:")
	SiteShare          float32 // Stratified calibration weight mass assigned to tenant samples (default 0.35)
	RunNeymanPearson   bool    // Tune per-class logit biases under strict zero-added-FPR constraint (default true)
	AllowlistClass     string  // Optional benign class name when absorbing VerifiedBenignSlices
	VerifiedBenignVecs [][]float32 // Optional analyst-verified benign vectors to absorb into anti-smuggling Allowlist
}

// TenantCalibrateReport records before/after calibration metrics on the validation suite.
type TenantCalibrateReport struct {
	TotalSamples      int     `json:"total_samples"`
	TenantSamples     int     `json:"tenant_samples"`
	OldTemperature    float32 `json:"old_temperature"`
	NewTemperature    float32 `json:"new_temperature"`
	BaselineBenignFP  int     `json:"baseline_benign_fp"`
	CalibratedBenignFP int    `json:"calibrated_benign_fp"`
	BaselineHardNegFP int     `json:"baseline_hard_neg_fp"`
	CalibratedHardNegFP int   `json:"calibrated_hard_neg_fp"`
	BaselineExactTP   int     `json:"baseline_exact_tp"`
	CalibratedExactTP int     `json:"calibrated_exact_tp"`
	AllowlistAdded    int     `json:"allowlist_added"`
}

// CalibrateTenant performs sub-second, zero-retrain tenant fine-tuning on an existing Model:
//  1. Stratified sample reweighting via BalanceSiteCalibrationWeights;
//  2. Binary Brier temperature scaling via CalibrateAttackTemperature;
//  3. Neyman-Pearson per-class logit bias calibration (zero added benign/hard-neg FP constraint);
//  4. Optional verified benign prototype veto absorption protected by the 3-layer anti-smuggling lock.
func (m *Model) CalibrateTenant(validation []Sample, cfg TenantCalibrateConfig) (*Model, TenantCalibrateReport, error) {
	var rep TenantCalibrateReport
	if m == nil {
		return nil, rep, errors.New("secvec: nil base model for tenant calibration")
	}
	if len(validation) == 0 {
		return nil, rep, errors.New("secvec: empty validation slice for tenant calibration")
	}
	share := cfg.SiteShare
	if share <= 0 {
		share = 0.35
	}
	weighted := BalanceSiteCalibrationWeights(validation, cfg.SiteGroupPrefix, share)
	rep.TotalSamples = len(weighted)
	if cfg.SiteGroupPrefix != "" {
		for i := range weighted {
			if strings.HasPrefix(weighted[i].GroupKey, cfg.SiteGroupPrefix) {
				rep.TenantSamples++
			}
		}
	}

	countMetrics := func(mod *Model) (benFP, hnFP, exTP int) {
		for i := range weighted {
			p := mod.predictWithPayload(weighted[i].inputVector(), weighted[i].RawPayload, false, true)
			meta := LookupClassMeta(weighted[i].Label)
			if !meta.IsAttack {
				if p.IsAttack {
					benFP++
					if weighted[i].IsHardNegative {
						hnFP++
					}
				}
			}
			if p.Label == weighted[i].Label {
				exTP++
			}
		}
		return
	}

	rep.OldTemperature = m.MLPTemp
	rep.BaselineBenignFP, rep.BaselineHardNegFP, rep.BaselineExactTP = countMetrics(m)

	out, err := m.CalibrateAttackTemperature(weighted)
	if err != nil {
		return nil, rep, err
	}
	rep.NewTemperature = out.MLPTemp

	if cfg.RunNeymanPearson {
		out, err = out.CalibrateNeymanPearsonBiases(weighted)
		if err != nil {
			return nil, rep, err
		}
	}

	if len(cfg.VerifiedBenignVecs) > 0 {
		cls := cfg.AllowlistClass
		if cls == "" {
			cls = ClassBenignStructured
		}
		meta := LookupClassMeta(cls)
		if meta.Name == "" || meta.IsAttack {
			meta = LookupClassMeta(ClassBenignStructured)
		}
		beforeAL := len(out.Allowlist)
		if err := out.LearnVerifiedAllowlistSlice(meta, cfg.VerifiedBenignVecs, 8); err == nil {
			rep.AllowlistAdded = len(out.Allowlist) - beforeAL
		}
	}

	rep.CalibratedBenignFP, rep.CalibratedHardNegFP, rep.CalibratedExactTP = countMetrics(out)
	return out, rep, nil
}
