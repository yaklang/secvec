package triage

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/morpheme"
)

// BatchOptions controls batch diagnosis, clustering granularity, and report verbosity.
type BatchOptions struct {
	ClusterSimThreshold float64 // Cosine threshold in Semantic128 to merge into sub-cluster (default 0.80)
	IncludePassReports  bool    // Include PASS cases in BatchDiagnosisReport.Reports
	OmitPerCaseReports  bool    // Keep only aggregate & cluster plans when diagnosing large corpora
}

// DefaultBatchOptions returns standard batch clustering settings.
func DefaultBatchOptions() BatchOptions {
	return BatchOptions{
		ClusterSimThreshold: 0.80,
		IncludePassReports:  false,
	}
}

// DiagnoseBatch runs full-chain diagnosis over a slice of CaseInputs, builds the B0..B6
// progressive error-resolution waterfall, clusters all FP/FN failures across attack categories
// by shared structural root cause, selects medoids & shortest minimal witnesses, and ranks
// clusters by ROI, coverage leverage, regression risk, and implementation cost (Directions 2 & 6).
func (e *Engine) DiagnoseBatch(cases []CaseInput, opts BatchOptions) BatchDiagnosisReport {
	start := time.Now()
	if opts.ClusterSimThreshold <= 0 {
		opts.ClusterSimThreshold = 0.80
	}

	out := BatchDiagnosisReport{
		TotalCases:        len(cases),
		ByOutcome:         make(map[string]int),
		ByStep:            make(map[TriageStep]int),
		ByCategory:        make(map[RootCauseCategory]int),
		ByDivergenceStage: make(map[PipelineStageID]int),
	}
	if len(cases) == 0 {
		return out
	}

	ws := morpheme.NewWorkspace()
	allReports := make([]TriageReport, len(cases))
	var errIndices []int

	var totalMal, totalBen int
	tierOrder := []string{
		secvec.AblationB0Baseline.String(),
		secvec.AblationB1LexicalAtoms.String(),
		secvec.AblationB2BoundaryEvidence.String(),
		secvec.AblationB3CompositeAtoms.String(),
		secvec.AblationB4PartialASTRelation.String(),
		secvec.AblationB5SemanticVector.String(),
		secvec.AblationB6LearnedModel.String(),
	}
	tierTP := make([]int, len(tierOrder))
	tierFN := make([]int, len(tierOrder))
	tierFP := make([]int, len(tierOrder))
	tierRegFN := make([]int, len(tierOrder))
	tierRegFP := make([]int, len(tierOrder))

	for i, c := range cases {
		if c.ID == "" {
			c.ID = fmt.Sprintf("case-%04d", i+1)
		}
		rep := e.DiagnoseWithWorkspace(c, ws)
		allReports[i] = rep

		outcome := rep.Recommendation.OutcomeType
		out.ByOutcome[outcome]++
		out.ByStep[rep.Recommendation.Step]++
		out.ByCategory[rep.Recommendation.Category]++
		out.ByDivergenceStage[rep.Recommendation.EarliestDivergence.Stage]++

		if rep.Expected == "attack" {
			totalMal++
		} else if rep.Expected == "benign" {
			totalBen++
		}

		// Accumulate progressive B0..B6 waterfall counters
		if len(rep.ModelContributions.TierLadder) == len(tierOrder) {
			b0Alert := rep.ModelContributions.TierLadder[0].Alert
			for ti, tv := range rep.ModelContributions.TierLadder {
				if rep.Expected == "attack" {
					if tv.Alert {
						tierTP[ti]++
					} else {
						tierFN[ti]++
						if b0Alert {
							tierRegFN[ti]++
						}
					}
				} else if rep.Expected == "benign" {
					if tv.Alert {
						tierFP[ti]++
						if !b0Alert {
							tierRegFP[ti]++
						}
					}
				}
			}
		}

		switch outcome {
		case "PASS":
			out.PassCount++
		case "FN":
			out.FNCount++
			out.TotalErrors++
			errIndices = append(errIndices, i)
		case "FP":
			out.FPCount++
			out.TotalErrors++
			errIndices = append(errIndices, i)
		}
	}

	// Build B0..B6 waterfall rows
	if e.opts.EnableTierLadder && (totalMal > 0 || totalBen > 0) {
		b0FN := tierFN[0]
		b0FP := tierFP[0]
		for ti, tName := range tierOrder {
			var recPct, fprPct float64
			if totalMal > 0 {
				recPct = round4(100.0 * float64(tierTP[ti]) / float64(totalMal))
			}
			if totalBen > 0 {
				fprPct = round4(100.0 * float64(tierFP[ti]) / float64(totalBen))
			}
			resolvedFN := b0FN - tierFN[ti]
			if resolvedFN < 0 {
				resolvedFN = 0
			}
			elimFP := b0FP - tierFP[ti]
			if elimFP < 0 {
				elimFP = 0
			}
			out.AblationWaterfall = append(out.AblationWaterfall, TierWaterfallRow{
				Tier:             tName,
				RemainingFN:      tierFN[ti],
				RemainingFP:      tierFP[ti],
				ResolvedFNVsB0:   resolvedFN,
				EliminatedFPVsB0: elimFP,
				RegressedFNVsB0:  tierRegFN[ti],
				RegressedFPVsB0:  tierRegFP[ti],
				RecallPct:        recPct,
				FPRPct:           fprPct,
			})
		}
	}

	// Cluster all FP/FN error reports across attack families by shared root cause + Semantic128 sub-clusters
	clusters := clusterErrorReports(allReports, errIndices, opts.ClusterSimThreshold)
	out.PrioritizedClusters = clusters
	out.ClusterCount = len(clusters)

	if out.TotalErrors > 0 && out.ClusterCount > 0 {
		out.CompressionRatio = round4(float64(out.TotalErrors) / float64(out.ClusterCount))
		out.ClusterReductionPct = round4(100.0 * (1.0 - float64(out.ClusterCount)/float64(out.TotalErrors)))

		var top3, top5 int
		for i, cl := range clusters {
			if cl.CrossFamilyCount >= 2 {
				out.CrossFamilyClusters++
			}
			if i < 3 {
				top3 += cl.MemberCount
			}
			if i < 5 {
				top5 += cl.MemberCount
			}
		}
		out.Top3ClusterCoverage = round4(100.0 * float64(top3) / float64(out.TotalErrors))
		out.Top5ClusterCoverage = round4(100.0 * float64(top5) / float64(out.TotalErrors))
	}

	if !opts.OmitPerCaseReports {
		for _, r := range allReports {
			if opts.IncludePassReports || r.Recommendation.OutcomeType != "PASS" {
				out.Reports = append(out.Reports, r)
			}
		}
	}

	elapsed := time.Since(start)
	out.ElapsedMs = round4(float64(elapsed.Microseconds()) / 1000.0)
	out.PerSampleUs = round4(float64(elapsed.Microseconds()) / float64(len(cases)))
	return out
}

type subCluster struct {
	outcome   string
	cat       RootCauseCategory
	step      TriageStep
	stage     PipelineStageID
	mech      string
	centroid  [morpheme.DimSemantic128]float64
	centNorm  float64
	members   []int // indices into allReports
}

func clusterErrorReports(allReports []TriageReport, errIndices []int, simThresh float64) []RootCauseCluster {
	if len(errIndices) == 0 {
		return nil
	}

	// Step 1: Partition by coarse structural root-cause key:
	// (OutcomeType, RootCauseCategory, DivergenceStage, MechanismTag)
	// Notice AttackFamily is intentionally NOT part of the partition key so a single
	// root cause (e.g. C1 NEL splitter or widechar compatibility fold) unifies SQLi, CMDi, XSS, and SSTI!
	type coarseKey struct {
		outcome string
		cat     RootCauseCategory
		stage   PipelineStageID
		mech    string
	}
	buckets := make(map[coarseKey][]int)
	var bucketOrder []coarseKey
	for _, idx := range errIndices {
		r := &allReports[idx]
		k := coarseKey{
			outcome: r.Recommendation.OutcomeType,
			cat:     r.Recommendation.Category,
			stage:   r.Recommendation.EarliestDivergence.Stage,
			mech:    r.Recommendation.MechanismTag,
		}
		if _, exists := buckets[k]; !exists {
			bucketOrder = append(bucketOrder, k)
		}
		buckets[k] = append(buckets[k], idx)
	}

	// Step 2: Within each coarse mechanism bucket, perform deterministic Semantic128 cosine sub-clustering
	// only when a bucket is heterogeneous (sim < simThresh), keeping shared root-cause mechanisms compact!
	var subs []subCluster
	for _, k := range bucketOrder {
		mIndices := buckets[k]
		var localSubs []subCluster
		for _, rIdx := range mIndices {
			r := &allReports[rIdx]
			bestSub := -1
			bestSim := -1.0
			rNorm := sliceNorm(r.SemVec[:])

			for si := range localSubs {
				sc := &localSubs[si]
				sim := cosineFloat32WithFloat64(r.SemVec[:], sc.centroid[:], rNorm, sc.centNorm)
				if sim > bestSim {
					bestSim = sim
					bestSub = si
				}
			}
			// Merge into existing subcluster if Semantic128 cosine >= simThresh (or >= 0.62 within exact same fine mechanism tag)
			effectiveThresh := math.Min(simThresh, 0.62)
			if bestSub >= 0 && bestSim >= effectiveThresh {
				sc := &localSubs[bestSub]
				sc.members = append(sc.members, rIdx)
				updateRunningCentroid(&sc.centroid, &sc.centNorm, r.SemVec[:], len(sc.members))
			} else {
				var cent [morpheme.DimSemantic128]float64
				for d := 0; d < morpheme.DimSemantic128; d++ {
					cent[d] = float64(r.SemVec[d])
				}
				localSubs = append(localSubs, subCluster{
					outcome:  k.outcome,
					cat:      k.cat,
					step:     r.Recommendation.Step,
					stage:    k.stage,
					mech:     k.mech,
					centroid: cent,
					centNorm: rNorm,
					members:  []int{rIdx},
				})
			}
		}
		subs = append(subs, localSubs...)
	}

	// Step 3: Materialize RootCauseClusters with Medoid, Shortest Minimal Witness, ROI, Risk, and Verification Recipe
	totalErrors := len(errIndices)
	clusters := make([]RootCauseCluster, 0, len(subs))

	for ci, sc := range subs {
		medoidIdx, meanIntraSim := selectMedoid(allReports, sc.members)
		shortestIdx := selectShortestWitness(allReports, sc.members)
		med := &allReports[medoidIdx]
		sh := &allReports[shortestIdx]

		famSet := make(map[string]struct{})
		modeSet := make(map[string]struct{})
		fixedByTier := make(map[string]int)
		var maxOppCos float64
		var sumOppCos float64
		var oppCosN int
		var maxOppColl int
		sampleIDs := make([]string, 0, minInt(len(sc.members), 12))

		for _, rIdx := range sc.members {
			r := &allReports[rIdx]
			fam := nonEmpty(r.ExpectedFamily, nonEmpty(r.Baseline.Family, r.Track))
			if fam == "" {
				fam = r.Baseline.PredictedClass
			}
			if fam != "" {
				famSet[fam] = struct{}{}
			}
			modeSet[r.Morpheme.Mode] = struct{}{}
			if r.ModelContributions.FirstResolvingTier != "" {
				fixedByTier[r.ModelContributions.FirstResolvingTier]++
			}
			if r.Contrast != nil {
				sumOppCos += r.Contrast.Semantic128CosineSim
				oppCosN++
				if r.Contrast.Semantic128CosineSim > maxOppCos {
					maxOppCos = r.Contrast.Semantic128CosineSim
				}
				if r.Contrast.OppositeDensityWithin090 > maxOppColl {
					maxOppColl = r.Contrast.OppositeDensityWithin090
				}
			}
			if len(sampleIDs) < 12 {
				sampleIDs = append(sampleIDs, r.ID)
			}
		}

		fams := sortedMapKeys(famSet)
		modes := sortedMapKeys(modeSet)
		meanOppCos := maxOppCos
		if oppCosN > 0 {
			meanOppCos = sumOppCos / float64(oppCosN)
		}

		riskScore, riskLevel := estimateClusterRegressionRisk(sc.cat, sc.step, meanOppCos, maxOppColl)
		implCost, costWeight := estimateImplementationCost(sc.cat, sc.step, fixedByTier, len(sc.members))

		// ROI Priority Score: rewards large error coverage + cross-family leverage, discounts high regression risk & high cost
		crossFamBoost := 1.0 + 0.18*float64(maxInt(0, len(fams)-1))
		priority := (float64(len(sc.members)) * crossFamBoost * (1.0 - 0.45*riskScore)) / costWeight

		actionText := strings.Join(med.Recommendation.NextActions, " ")
		whyText := med.Recommendation.EarliestDivergence.Reason

		clusters = append(clusters, RootCauseCluster{
			ClusterID:              fmt.Sprintf("RC-%02d", ci+1),
			OutcomeType:            sc.outcome,
			Category:               sc.cat,
			CategoryCN:             sc.cat.CNLabel(),
			Step:                   sc.step,
			DivergenceStage:        sc.stage,
			MechanismTag:           sc.mech,
			MemberCount:            len(sc.members),
			ShareOfErrorsPct:       round4(100.0 * float64(len(sc.members)) / float64(totalErrors)),
			AttackFamilies:         fams,
			CrossFamilyCount:       len(fams),
			Modes:                  modes,
			MedoidID:               med.ID,
			MedoidExcerpt:          med.InputExcerpt,
			MedoidAtomRibbon:       med.Morpheme.AtomRibbon,
			ShortestWitnessID:      sh.ID,
			ShortestWitnessExcerpt: sh.InputExcerpt,
			MeanIntraClusterSim:    round4(meanIntraSim),
			NearestOppositeCosSim:  round4(meanOppCos),
			OppositeCollisionCount: maxOppColl,
			AlreadyFixedByTier:     fixedByTier,
			EstimatedMaxGainCases:  len(sc.members),
			RegressionRiskScore:    round4(riskScore),
			RegressionRiskLevel:    riskLevel,
			ImplementationCost:     implCost,
			PriorityScore:          round4(priority),
			TargetLayer:            med.Recommendation.EarliestDivergence.TargetLayer,
			SuggestedFiles:         med.Recommendation.EarliestDivergence.SuggestedFiles,
			WhyItHappened:          whyText,
			RecommendedFix:         actionText,
			VerificationRecipe:     med.Recommendation.VerificationSteps,
			SampleMemberIDs:        sampleIDs,
		})
	}

	// Sort clusters by PriorityScore DESC, tie-breaking by MemberCount DESC and ClusterID ASC
	sort.Slice(clusters, func(i, j int) bool {
		if math.Abs(clusters[i].PriorityScore-clusters[j].PriorityScore) > 1e-6 {
			return clusters[i].PriorityScore > clusters[j].PriorityScore
		}
		if clusters[i].MemberCount != clusters[j].MemberCount {
			return clusters[i].MemberCount > clusters[j].MemberCount
		}
		return clusters[i].MechanismTag < clusters[j].MechanismTag
	})
	for i := range clusters {
		clusters[i].Rank = i + 1
		clusters[i].ClusterID = fmt.Sprintf("RC-%02d", i+1)
	}
	return clusters
}

func selectMedoid(allReports []TriageReport, members []int) (medoidIdx int, meanSim float64) {
	if len(members) == 1 {
		return members[0], 1.0
	}
	// Cap pairwise check at 64 members for guaranteed O(1) bounded cluster medoid runtime
	capN := minInt(len(members), 64)
	bestIdx := members[0]
	bestSum := -1e9
	for i := 0; i < capN; i++ {
		ri := &allReports[members[i]]
		ni := sliceNorm(ri.SemVec[:])
		var sum float64
		for j := 0; j < capN; j++ {
			if i == j {
				sum += 1.0
				continue
			}
			rj := &allReports[members[j]]
			sum += cosineWithNorms(ri.SemVec[:], rj.SemVec[:], ni, sliceNorm(rj.SemVec[:]))
		}
		if sum > bestSum {
			bestSum = sum
			bestIdx = members[i]
		}
	}
	return bestIdx, bestSum / float64(capN)
}

func selectShortestWitness(allReports []TriageReport, members []int) int {
	best := members[0]
	bestLen := allReports[best].InputLength
	for _, idx := range members[1:] {
		if allReports[idx].InputLength > 0 && allReports[idx].InputLength < bestLen {
			best = idx
			bestLen = allReports[idx].InputLength
		}
	}
	return best
}

func estimateClusterRegressionRisk(cat RootCauseCategory, step TriageStep, meanOppCos float64, oppColl int) (float64, string) {
	if cat == RCMissingBusinessContext || step == Step4RequireURLHTTPContextAbstain {
		return 0.90, "HIGH"
	}
	risk := 0.15
	if meanOppCos >= 0.94 {
		risk += 0.50
	} else if meanOppCos >= 0.88 {
		risk += 0.32
	} else if meanOppCos >= 0.78 {
		risk += 0.15
	}
	if oppColl >= 20 {
		risk += 0.20
	} else if oppColl >= 5 {
		risk += 0.10
	}
	if risk > 0.95 {
		risk = 0.95
	}
	switch {
	case risk >= 0.60:
		return risk, "HIGH"
	case risk >= 0.35:
		return risk, "MEDIUM"
	default:
		return risk, "LOW"
	}
}

func estimateImplementationCost(cat RootCauseCategory, step TriageStep, fixedByTier map[string]int, memberCount int) (string, float64) {
	totalAlready := 0
	for _, v := range fixedByTier {
		totalAlready += v
	}
	// If existing experimental sidecar tiers B1..B6 already resolve >= 50% of this cluster, integration cost is LOW!
	if memberCount > 0 && float64(totalAlready)/float64(memberCount) >= 0.50 {
		return "LOW", 1.0
	}
	switch cat {
	case RCModelClassificationBias:
		return "LOW", 1.15
	case RCLexicalAtomGap, RCFeatureProjectionLoss:
		return "MEDIUM", 1.50
	case RCStructuralReductionError:
		return "MEDIUM", 1.65
	case RCMissingBusinessContext:
		return "HIGH", 2.40
	default:
		if step == Step3CalibrateOrTrainModel {
			return "LOW", 1.15
		}
		return "MEDIUM", 1.60
	}
}

func updateRunningCentroid(cent *[morpheme.DimSemantic128]float64, norm *float64, x []float32, count int) {
	wNew := 1.0 / float64(count)
	wOld := 1.0 - wNew
	var sq float64
	for d := 0; d < morpheme.DimSemantic128; d++ {
		v := cent[d]*wOld + float64(x[d])*wNew
		cent[d] = v
		sq += v * v
	}
	*norm = math.Sqrt(sq)
}

func cosineFloat32WithFloat64(a []float32, b []float64, na, nb float64) float64 {
	if na < 1e-12 && nb < 1e-12 {
		return 1.0
	}
	if na < 1e-12 || nb < 1e-12 {
		return 0.0
	}
	var dot float64
	for i := 0; i < len(a) && i < len(b); i++ {
		dot += float64(a[i]) * b[i]
	}
	return dot / (na * nb)
}

func sortedMapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
