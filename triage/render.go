package triage

import (
	"fmt"
	"io"
	"strings"
)

// RenderSingleReport formats a clear, developer- and Agent-friendly visual full-chain X-Ray
// with Earliest Divergence banner, 8-stage trace, 3-axis completeness bars, side-by-side
// contrastive feature delta, model log-odds contributions, B0..B6 tier ladder, and prescription.
func RenderSingleReport(w io.Writer, rep TriageReport) {
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, " SecVec Morpheme Full-Chain X-Ray & Root-Cause Diagnostic Report\n")
	if rep.ID != "" {
		fmt.Fprintf(w, " Case ID   : %s", rep.ID)
		if rep.Track != "" {
			fmt.Fprintf(w, "  [Track: %s]", rep.Track)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, " Mode      : %s | Len: %d B | Expected: %s | Outcome: %s\n",
		rep.Morpheme.Mode, rep.InputLength, nonEmpty(rep.Expected, "(exploratory)"), rep.Recommendation.OutcomeType)
	fmt.Fprintf(w, " Excerpt   : %q\n", rep.InputExcerpt)
	fmt.Fprintf(w, "================================================================================\n")

	div := rep.Recommendation.EarliestDivergence
	fmt.Fprintf(w, ">>> EARLIEST DIVERGENCE : [%d] %s  -->  %s (%s)\n",
		div.StageIndex, div.Stage, div.Category, div.CategoryCN)
	fmt.Fprintf(w, ">>> MECHANISM & LAYER   : %s  @  %s\n", div.MechanismTag, div.TargetLayer)
	fmt.Fprintf(w, ">>> GOVERNANCE STEP     : %s\n", rep.Recommendation.Step)
	fmt.Fprintf(w, "--------------------------------------------------------------------------------\n")

	// [1] 8-Stage End-to-End Trace
	fmt.Fprintf(w, "[1] Full-Chain 8-Stage Observability Trace:\n")
	for _, st := range rep.StageTraces {
		marker := "  OK  "
		switch st.Status {
		case "DIVERGED":
			marker = ">>!!<<"
		case "DEGRADED":
			marker = " WARN "
		case "CONTEXT_AMBIGUOUS":
			marker = " CTX? "
		}
		fmt.Fprintf(w, "    [%s] S%d %-24s | %s\n", marker, st.Index, string(st.Stage)[3:], st.Summary)
		for _, anom := range st.Anomalies {
			fmt.Fprintf(w, "             \\-> Reason: %s\n", anom)
		}
	}

	// [2] 3-Axis Independent Completeness & Confidence Profile
	cp := rep.Completeness
	fmt.Fprintf(w, "\n[2] Boundary & Incomplete Semantics Profile (3 Orthogonal Axes):\n")
	fmt.Fprintf(w, "    Analysis Completeness : %s %.2f  (Overflow=%v, Truncated=%v)\n",
		asciiBar(cp.AnalysisCompleteness, 16), cp.AnalysisCompleteness, cp.HasResourceOverflow, cp.IsTruncated)
	fmt.Fprintf(w, "    Evidence Completeness : %s %.2f  (Discontinuity=%v, DecodeDelta=%v, CrossFieldLeak=%v)\n",
		asciiBar(cp.EvidenceCompleteness, 16), cp.EvidenceCompleteness, cp.HasDiscontinuity, cp.HasDecodeDelta, cp.CrossFieldLeakage)
	fmt.Fprintf(w, "    Decision Confidence   : %s %.2f  (Lang=%s, Ambiguity=%.2f, Conflict=%.2f)\n",
		asciiBar(cp.DecisionConfidence, 16), cp.DecisionConfidence, rep.Morpheme.DominantLanguage, rep.Morpheme.LanguageAmbiguity, rep.Morpheme.LanguageConflict)
	if rep.Morpheme.Mode == "http" {
		fmt.Fprintf(w, "    HTTP Context          : %s %s (Dissected Fields=%d with TransportBoundary isolation)\n",
			rep.Baseline.HTTPMethod, rep.Baseline.HTTPPath, rep.Baseline.HTTPFields)
		if f := rep.Morpheme.Field; f != nil {
			fmt.Fprintf(w, "    Field %d (%s), attributed=%t, field-relative offsets", f.Index, f.Location, f.Attributed)
			if f.WireSpan != nil {
				fmt.Fprintf(w, ", wire=[%d,%d)", f.WireSpan[0], f.WireSpan[1])
			}
			fmt.Fprintln(w)
		}
	}
	for _, d := range cp.Diagnostics {
		fmt.Fprintf(w, "    * %s\n", d)
	}

	// [3] Structural Morpheme & Partial-AST Details
	fmt.Fprintf(w, "\n[3] Streaming Morpheme, Boundary & Partial-AST Evidence:\n")
	fmt.Fprintf(w, "    Atom Ribbon : %s\n", rep.Morpheme.AtomRibbon)
	if len(rep.Morpheme.NotableBoundaries) > 0 {
		fmt.Fprintf(w, "    Notable Boundaries:\n")
		for _, b := range rep.Morpheme.NotableBoundaries {
			fmt.Fprintf(w, "      - #%d [%d:%d] %-10s kinds=%v lowConf=%v decoded=%v barrier=%v\n",
				b.Index, b.RawSpan[0], b.RawSpan[1], b.Strength, b.Kinds, b.LowConf, b.Decoded, b.HardBarrier)
		}
	}
	if len(rep.Morpheme.Composites) > 0 {
		fmt.Fprintf(w, "    Reduced Composite Atoms & Partial-AST Fragments:\n")
		for _, c := range rep.Morpheme.Composites {
			fmt.Fprintf(w, "      - [%d:%d] %-19s (%s) truth=%s rel=%s depth=%d excerpt=%q\n",
				c.RawSpan[0], c.RawSpan[1], c.Kind, c.Fragment, c.Truth, c.ValRel, c.Depth, c.Excerpt)
		}
	}
	if len(rep.Morpheme.TopSemanticCoords) > 0 {
		fmt.Fprintf(w, "    Top White-Box Semantic128 Activations:\n")
		for i, f := range rep.Morpheme.TopSemanticCoords {
			if i >= 6 {
				break
			}
			fmt.Fprintf(w, "      - Sem128[%03d] %-32s = %.4f\n", f.Dim, f.Name, f.Value)
		}
	}

	// [4] Minimal-Difference Positive/Negative Contrastive Explanation
	if rep.Contrast != nil {
		cd := rep.Contrast
		fmt.Fprintf(w, "\n[4] Minimal-Diff Contrastive Analysis (source=%s vs %q):\n", cd.Source, cd.ContrastExcerpt)
		if cd.NearestOpposite != nil {
			fmt.Fprintf(w, "    Nearest Opposite Twin : [%s] %s (%q) | TokenEditSim=%.3f | Collisions>=0.90: %d\n",
				cd.NearestOpposite.ID, cd.NearestOpposite.Label, cd.NearestOpposite.Excerpt, cd.NearestOpposite.TokenEditSim, cd.OppositeDensityWithin090)
		}
		if cd.NearestSameClass != nil {
			fmt.Fprintf(w, "    Nearest Same-Class    : [%s] %s (%q) | Sem128Cos=%.4f\n",
				cd.NearestSameClass.ID, cd.NearestSameClass.Label, cd.NearestSameClass.Excerpt, cd.NearestSameClass.Semantic128Cos)
		}
		if cd.ContrastAtomRibbon != "" {
			fmt.Fprintf(w, "    Input Ribbon    : %s\n", truncateStr(cd.InputAtomRibbon, 78))
			fmt.Fprintf(w, "    Contrast Ribbon : %s\n", truncateStr(cd.ContrastAtomRibbon, 78))
		}
		fmt.Fprintf(w, "    Legacy PVec2x Cosine Sim : %.4f (Separable=%v)\n", cd.LegacyPVec2xCosineSim, cd.SeparableInPVec2x)
		fmt.Fprintf(w, "    Semantic128   Cosine Sim : %.4f (Separable=%v)\n", cd.Semantic128CosineSim, cd.SeparableInSemantic128)
		for i, d := range cd.TopSeparatingCoords {
			if i >= 5 {
				break
			}
			fmt.Fprintf(w, "      [SEPARATING]  %s[%03d] %-30s input=%.3f vs opp=%.3f (|diff|=%.3f)\n",
				d.Space, d.Dim, d.Name, d.InputVal, d.ContrastVal, d.AbsDiff)
		}
		for i, d := range cd.MissingFeatures {
			if i >= 3 {
				break
			}
			fmt.Fprintf(w, "      [MISSING]     %s[%03d] %-30s input=%.3f vs same_anchor=%.3f\n",
				d.Space, d.Dim, d.Name, d.InputVal, d.ContrastVal)
		}
		for i, d := range cd.ConflictingFeatures {
			if i >= 3 {
				break
			}
			fmt.Fprintf(w, "      [CONFLICTING] %s[%03d] %-30s active=%.3f (%s)\n",
				d.Space, d.Dim, d.Name, d.InputVal, d.Role)
		}
		for i, d := range cd.NonDiscriminativeFeatures {
			if i >= 3 {
				break
			}
			fmt.Fprintf(w, "      [COLLIDING]   %s[%03d] %-30s input=%.3f ~= opp=%.3f\n",
				d.Space, d.Dim, d.Name, d.InputVal, d.ContrastVal)
		}
	}

	// [5] Model Contributions & Progressive B0..B6 Tier Ladder
	mc := rep.ModelContributions
	fmt.Fprintf(w, "\n[5] Model Attribution & Progressive B0..B6 Tier Resolution Ladder:\n")
	fmt.Fprintf(w, "    B0 Detector  : Alert=%v | Review=%v | Risk=%.4f | Family=%s | Pred=%s (conf=%.3f, tier=%s)\n",
		rep.Baseline.Alert, rep.Baseline.Review, rep.Baseline.Risk,
		nonEmpty(rep.Baseline.Family, "-"), mc.BaselineTopClass, mc.BaselineConfidence, mc.BaselineTier)
	fmt.Fprintf(w, "    PVec2x Balance: AttackPrimPeak=%.3f vs BenignSuppressorPeak=%.3f (Conflict=%v)\n",
		mc.PVec2xPrimitivePeak, mc.PVec2xSuppressorPeak, mc.SuppressorConflict)
	if mc.SidecarTopClass != "" {
		fmt.Fprintf(w, "    Sidecar (222d): Top=%s | AttackProb=%.4f | CentroidCos=%.4f\n",
			mc.SidecarTopClass, mc.SidecarAttackProb, mc.SidecarCentroidCos)
		for i, a := range mc.TopAttackPushingCoords {
			if i >= 3 {
				break
			}
			fmt.Fprintf(w, "      (+Attack) %s[%03d] %-30s val=%.3f  logOdds=%+.3f\n",
				a.Space, a.Dim, a.Name, a.Value, a.LogOddsContrib)
		}
		for i, b := range mc.TopBenignPullingCoords {
			if i >= 3 {
				break
			}
			fmt.Fprintf(w, "      (-Benign) %s[%03d] %-30s val=%.3f  logOdds=%+.3f\n",
				b.Space, b.Dim, b.Name, b.Value, b.LogOddsContrib)
		}
	}
	if len(mc.TierLadder) > 0 {
		var steps []string
		for _, tv := range mc.TierLadder {
			short := strings.SplitN(tv.Tier, "_", 2)[0]
			tag := "pass"
			if tv.Alert {
				tag = "ALERT"
			} else if tv.Review {
				tag = "REVW"
			}
			steps = append(steps, fmt.Sprintf("%s:%s", short, tag))
		}
		fmt.Fprintf(w, "    Tier Waterfall: %s", strings.Join(steps, " -> "))
		if mc.FirstResolvingTier != "" {
			fmt.Fprintf(w, "  [First Fixed @ %s]", mc.FirstResolvingTier)
		}
		fmt.Fprintln(w)
	}

	// [6] Deterministic Action & Verification Prescription
	fmt.Fprintf(w, "\n[6] Actionable Engineering Prescription & Verification Plan:\n")
	fmt.Fprintf(w, "    Summary: %s\n", rep.Recommendation.Summary)
	if len(div.SuggestedFiles) > 0 {
		fmt.Fprintf(w, "    Target Files : %s\n", strings.Join(div.SuggestedFiles, ", "))
	}
	for _, rc := range rep.Recommendation.RootCauses {
		fmt.Fprintf(w, "    - Why        : %s\n", rc)
	}
	for _, act := range rep.Recommendation.NextActions {
		fmt.Fprintf(w, "    + Fix Action : %s\n", act)
	}
	for _, vf := range rep.Recommendation.VerificationSteps {
		fmt.Fprintf(w, "    ? Verify     : %s\n", vf)
	}
	for _, g := range rep.Recommendation.Guardrails {
		fmt.Fprintf(w, "    ! Guardrail  : %s\n", g)
	}
	fmt.Fprintf(w, "================================================================================\n")
}

// RenderBatchReport formats the prioritized cross-family root-cause cluster plan and B0..B6 waterfall.
func RenderBatchReport(w io.Writer, rep BatchDiagnosisReport, showIndividual bool) {
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, " SecVec Batch FP/FN Root-Cause Clustering & ROI Optimization Plan\n")
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, " Total Evaluated : %d cases (Elapsed: %.2f ms | %.1f us/sample)\n", rep.TotalCases, rep.ElapsedMs, rep.PerSampleUs)
	fmt.Fprintf(w, " Verdict Summary : PASS=%d | REVIEW=%d | Total Errors=%d (FN=%d, FP=%d)\n", rep.PassCount, rep.ByOutcome["REVIEW"], rep.TotalErrors, rep.FNCount, rep.FPCount)
	fmt.Fprintf(w, " Cluster Summary : %d errors -> %d root-cause clusters (Compression=%.2fx, Reduction=%.1f%%)\n",
		rep.TotalErrors, rep.ClusterCount, rep.CompressionRatio, rep.ClusterReductionPct)
	fmt.Fprintf(w, " Cross-Family    : %d clusters unify >=2 attack families | Top-3 Cover=%.1f%% | Top-5 Cover=%.1f%%\n",
		rep.CrossFamilyClusters, rep.Top3ClusterCoverage, rep.Top5ClusterCoverage)
	fmt.Fprintf(w, " 5-Way Categories: %v\n", rep.ByCategory)
	fmt.Fprintf(w, " 4-Step SOP      : %v\n", rep.ByStep)
	fmt.Fprintf(w, " Divergence Stage: %v\n", rep.ByDivergenceStage)

	if len(rep.AblationWaterfall) > 0 {
		fmt.Fprintf(w, "\n[A] Progressive Layer-by-Layer Error Resolution Waterfall (B0 -> B6):\n")
		fmt.Fprintf(w, "    %-26s | %-6s | %-6s | %-9s | %-9s | %-7s | %-7s\n",
			"Tier", "RemFN", "RemFP", "FixedFN", "ElimFP", "Recall%", "FPR%")
		fmt.Fprintf(w, "    %s\n", strings.Repeat("-", 84))
		for _, row := range rep.AblationWaterfall {
			fmt.Fprintf(w, "    %-26s | %6d | %6d | %+9d | %+9d | %6.2f%% | %6.2f%%\n",
				row.Tier, row.RemainingFN, row.RemainingFP, row.ResolvedFNVsB0, row.EliminatedFPVsB0, row.RecallPct, row.FPRPct)
		}
	}

	if len(rep.PrioritizedClusters) > 0 {
		fmt.Fprintf(w, "\n[B] Prioritized Root-Cause Clusters (Ranked by Coverage ROI / Risk / Cost):\n")
		for _, cl := range rep.PrioritizedClusters {
			fmt.Fprintf(w, "--------------------------------------------------------------------------------\n")
			fmt.Fprintf(w, " #%d [%s] %s | %s (%s) @ %s\n",
				cl.Rank, cl.ClusterID, cl.OutcomeType, cl.Category, cl.CategoryCN, cl.DivergenceStage)
			fmt.Fprintf(w, "    Mechanism     : %s  (Step: %s)\n", cl.MechanismTag, cl.Step)
			fmt.Fprintf(w, "    Impact Scale  : %d samples (%.1f%% of errors) | Families(%d): %v | Modes: %v\n",
				cl.MemberCount, cl.ShareOfErrorsPct, cl.CrossFamilyCount, cl.AttackFamilies, cl.Modes)
			fmt.Fprintf(w, "    ROI & Risk    : Priority=%.2f | RegressionRisk=%s (%.2f, oppCos=%.3f) | Cost=%s\n",
				cl.PriorityScore, cl.RegressionRiskLevel, cl.RegressionRiskScore, cl.NearestOppositeCosSim, cl.ImplementationCost)
			if len(cl.AlreadyFixedByTier) > 0 {
				fmt.Fprintf(w, "    Sidecar Gain  : Already resolved by experimental tiers: %v\n", cl.AlreadyFixedByTier)
			}
			fmt.Fprintf(w, "    Target Layer  : %s (%s)\n", cl.TargetLayer, strings.Join(cl.SuggestedFiles, ", "))
			fmt.Fprintf(w, "    Medoid [%s] : %q\n", cl.MedoidID, cl.MedoidExcerpt)
			fmt.Fprintf(w, "    MinWitness[%s]: %q\n", cl.ShortestWitnessID, cl.ShortestWitnessExcerpt)
			fmt.Fprintf(w, "    Why           : %s\n", cl.WhyItHappened)
			fmt.Fprintf(w, "    Fix Strategy  : %s\n", cl.RecommendedFix)
			if len(cl.VerificationRecipe) > 0 {
				fmt.Fprintf(w, "    Verify        : %s\n", cl.VerificationRecipe[0])
			}
		}
	}
	fmt.Fprintf(w, "================================================================================\n")

	if showIndividual {
		for _, r := range rep.Reports {
			if r.Recommendation.OutcomeType != "PASS" {
				RenderSingleReport(w, r)
			}
		}
	}
}

// RenderReplayDiff formats an incremental replay & historical regression diff report.
func RenderReplayDiff(w io.Writer, diff ReplayDiffReport) {
	status := "PASS (ZERO REGRESSION)"
	if diff.HasBlockingRegression {
		status = "BLOCKED (REGRESSION DETECTED!)"
	}
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, " SecVec Incremental Replay & Regression Diff: %s -> %s\n", diff.BaselineLabel, diff.CandidateLabel)
	fmt.Fprintf(w, " Gate Status   : %s  (Compared=%d)\n", status, diff.ComparedCases)
	fmt.Fprintf(w, " Gains         : FixedFN=+%d | EliminatedFP=+%d\n", diff.FixedFN, diff.EliminatedFP)
	fmt.Fprintf(w, " Regressions   : LostHits=%d | NewBusinessFP=%d | FamilyDrifts=%d\n",
		diff.RegressedLostHits, diff.RegressedNewFP, diff.FamilyDrifts)
	fmt.Fprintf(w, "================================================================================\n")
	for i, ch := range diff.Changes {
		if i >= 30 {
			fmt.Fprintf(w, " ... (%d additional changed samples omitted)\n", len(diff.Changes)-30)
			break
		}
		fmt.Fprintf(w, "  %-20s | %-18s | base(alert=%v, fam=%s, risk=%.3f) -> cand(alert=%v, fam=%s, risk=%.3f, basis=%s)\n",
			ch.ChangeType, ch.ID, ch.BaseAlert, nonEmpty(ch.BaseFamily, "-"), ch.BaseRisk,
			ch.CandAlert, nonEmpty(ch.CandFamily, "-"), ch.CandRisk, nonEmpty(ch.CandBasis, "-"))
	}
}

func asciiBar(v float64, width int) string {
	if v < 0 {
		v = 0
	}
	if v > 1 {
		v = 1
	}
	filled := int(v*float64(width) + 0.5)
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("#", filled) + strings.Repeat(".", width-filled) + "]"
}
