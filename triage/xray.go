package triage

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

// EngineOptions configures an offline diagnostic Engine.
type EngineOptions struct {
	EnableAutoContrast bool
	EnableSidecarModel bool
	EnableTierLadder   bool
	CustomBudget       *morpheme.ResourceBudget
	ReferenceSamples   []secvec.AuthorizedMorphemeSample // Optional override; defaults to authorized trainSet ONLY
}

// DefaultEngineOptions enables full-chain 8-stage observability, authorized corpus
// auto-contrast retrieval, sidecar linear feature attribution, and B0..B6 tier ladder.
func DefaultEngineOptions() EngineOptions {
	return EngineOptions{
		EnableAutoContrast: true,
		EnableSidecarModel: true,
		EnableTierLadder:   true,
	}
}

// Engine holds read-only cached models and the strictly train-isolated reference corpus index
// so batch diagnosis runs in microseconds per sample with zero redundant model/index reloads.
type Engine struct {
	opts         EngineOptions
	payloadModel *secvec.Model
	sidecarModel *secvec.MorphemeSidecarModel
	refIndex     *ReferenceCorpusIndex
}

var (
	defaultEngineOnce sync.Once
	defaultEngineInst *Engine
	defaultEngineErr  error
)

// DefaultEngine returns a lazily initialized, process-wide read-only diagnostic Engine.
func DefaultEngine() (*Engine, error) {
	defaultEngineOnce.Do(func() {
		defaultEngineInst, defaultEngineErr = NewEngine(DefaultEngineOptions())
	})
	return defaultEngineInst, defaultEngineErr
}

// NewEngine initializes an offline diagnostic Engine.
// Training and reference indexing use STRICTLY authorized training data (zero holdout contact).
func NewEngine(opts EngineOptions) (*Engine, error) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		return nil, fmt.Errorf("triage: load DefaultPayloadModel: %w", err)
	}
	eng := &Engine{
		opts:         opts,
		payloadModel: pm,
	}

	var trainSamples []secvec.AuthorizedMorphemeSample
	if opts.EnableAutoContrast || opts.EnableSidecarModel {
		if len(opts.ReferenceSamples) > 0 {
			trainSamples = opts.ReferenceSamples
		} else {
			trainSamples, _ = secvec.BuildAuthorizedMorphemeTrainingSamples()
		}
	}

	if opts.EnableAutoContrast && len(trainSamples) > 0 {
		eng.refIndex = NewReferenceIndexFromSamples(trainSamples)
	}
	if opts.EnableSidecarModel && len(trainSamples) >= 16 {
		mdl, err := secvec.TrainMorphemeSidecarModel(
			trainSamples,
			secvec.RepFusedCore,
			"secvec.BuildPayloadBenchmarkDataset().trainSet ONLY (strictly train-isolated)",
		)
		if err == nil {
			eng.sidecarModel = mdl
		}
	}
	return eng, nil
}

// ReferenceIndex exposes the Engine's authorized reference index for disjointness auditing.
func (e *Engine) ReferenceIndex() *ReferenceCorpusIndex {
	if e == nil {
		return nil
	}
	return e.refIndex
}

// SidecarModel exposes the Engine's authorized sidecar model.
func (e *Engine) SidecarModel() *secvec.MorphemeSidecarModel {
	if e == nil {
		return nil
	}
	return e.sidecarModel
}

// RunTriage executes full-chain single-sample diagnosis using the cached DefaultEngine.
func RunTriage(c CaseInput) TriageReport {
	eng, err := DefaultEngine()
	if err != nil {
		panic(err)
	}
	return eng.Diagnose(c)
}

// Diagnose runs full 8-stage observability, minimal-diff contrast, 5-way separability,
// and 3-axis completeness profiling on one CaseInput.
func (e *Engine) Diagnose(c CaseInput) TriageReport {
	ws := morpheme.NewWorkspace()
	return e.DiagnoseWithWorkspace(c, ws)
}

// DiagnoseWithWorkspace reuses a caller-supplied morpheme.Workspace for high-throughput batch runs.
func (e *Engine) DiagnoseWithWorkspace(c CaseInput, ws *morpheme.Workspace) TriageReport {
	if ws == nil {
		ws = morpheme.NewWorkspace()
	}
	mMode, normMode := parseInputMode(c.Mode)
	rawBytes := []byte(c.Input)

	cfg := morpheme.DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly = mMode, mMode != morpheme.ModePayload
	if e.opts.CustomBudget != nil {
		cfg.Budget = *e.opts.CustomBudget
	}

	var (
		base              BaselineVerdict
		minirehsSyn       MinirehsSyntaxSummary
		effectiveVecBytes = rawBytes
		selected          *secvec.MorphemeHTTPField
		overflow          int
		crossFieldLeak    bool
		httpFieldsCount   = 0
	)

	syntaxOpts := secvec.PayloadResultOptions{
		Syntax: ragel.SyntaxOptions{
			Languages:     ragel.SyntaxAll,
			IncludeBase64: true,
		},
	}

	if normMode == "http" {
		var fields []secvec.MorphemeHTTPField
		var err error
		base, fields, err = e.inspectHTTP(rawBytes)
		if err != nil {
			base = BaselineVerdict{Review: true, Incomplete: true, Source: "evaluation_error"}
			fields = nil
		}
		base.HTTPFields, httpFieldsCount = len(fields), len(fields)
		line, _, _ := strings.Cut(c.Input, "\n")
		if req := strings.Fields(line); len(req) >= 2 {
			base.HTTPMethod = req[0]
			base.HTTPPath, _, _ = strings.Cut(req[1], "?")
		}
		selected, ws, overflow = secvec.InspectMorphemeFields(fields, cfg, ws)
		effectiveVecBytes = nil
		if selected != nil {
			effectiveVecBytes, cfg.Mode = selected.Raw, selected.Mode
			dRes, err := e.payloadModel.DetectPayloadResult(effectiveVecBytes, syntaxOpts)
			if err == nil {
				minirehsSyn = extractMinirehsSyntax(dRes)
			}
			for _, comp := range ws.EffectiveComposites() {
				if comp.RawStart > comp.RawEnd || int(comp.RawEnd) > len(effectiveVecBytes) {
					crossFieldLeak = true
					break
				}
			}
		}
		// The request verdict belongs to B0. All local offsets, projections
		// and contrast inputs refer to one field, never a flattened message.
		c.Input = string(effectiveVecBytes)
	} else {
		if cfg.DeclaredOnly {
			secvec.MorphemeHTTPField{Raw: rawBytes, Mode: cfg.Mode}.ScanInto(ws, cfg)
		} else {
			ws.Scan(rawBytes, cfg)
		}
		res, _ := e.payloadModel.DetectPayload(rawBytes)
		dRes, _ := e.payloadModel.DetectPayloadResult(rawBytes, syntaxOpts)
		minirehsSyn = extractMinirehsSyntax(dRes)
		base = BaselineVerdict{
			Alert:          res.Alert,
			Review:         res.Review,
			Incomplete:     res.Incomplete || !dRes.Coverage.Complete,
			Risk:           res.Risk,
			Family:         nonEmpty(res.Family, dRes.Family),
			Source:         string(res.Source),
			PredictedClass: res.Prediction.Label,
			ModelIsAttack:  res.Prediction.IsAttack,
			Confidence:     res.Prediction.Confidence,
		}
	}

	// Match the replay decision. Dissected fields supply explanations only.
	if normMode != "payload" && normMode != "http" {
		native, err := e.evaluateSingleTier(normMode, rawBytes, secvec.AblationB0Baseline, nil)
		if err != nil {
			base = BaselineVerdict{Review: true, Incomplete: true, Source: "evaluation_error"}
		} else {
			base.Alert, base.Review, base.Incomplete = native.DetectorAlert, native.Review, native.Incomplete
			base.Risk, base.Family, base.Source = float32(native.RiskScore), native.Family, native.Basis
			base.ModelIsAttack = native.ModelAttack
		}
	}
	semVec := ws.ProjectVector()
	var pvec2x secvec.PVec2x
	hasField := normMode != "http" || selected != nil
	if hasField {
		pvec2x = secvec.EmbedPayload2x(effectiveVecBytes)
	}
	msum := buildMorphemeSummary(ws, semVec, pvec2x, minirehsSyn, effectiveVecBytes, normMode)
	msum.OverflowFields = overflow
	if selected != nil {
		msum.Field = &FieldCoordinates{Execution: selected.Execution, Index: selected.Index, Location: string(selected.Location), Attributed: selected.Attributed}
		if span := selected.Wire; span.End > span.Start {
			msum.Field.WireSpan = &[2]int{span.Start, span.End}
		}
	}
	if base.Source == "field_proxy" && overflow > 0 {
		base.Alert, base.Review, base.Incomplete = false, true, true
	}

	expNorm, outcome := resolveExpectedOutcome(c.Expected, base.Alert)
	targetIsAttack := expNorm == "attack" || (expNorm == "" && base.Alert)

	// Direction 1 & 6: Model contribution attribution & B0..B6 progressive tier ladder
	modelContrib := e.buildModelContributions(rawBytes, effectiveVecBytes, normMode, expNorm, ws, semVec, pvec2x)

	// Direction 3: Manual or Automatic Minimal-Difference Corpus Contrast
	var contrastDiag *ContrastDiagnosis
	canCompare := hasField && overflow == 0 && !base.Incomplete && !ws.Status.IsIncomplete() && ws.Status&morpheme.StatusInvalidEncoding == 0
	if canCompare && strings.TrimSpace(c.Contrast) != "" {
		contrastDiag = e.analyzeManualContrast(effectiveVecBytes, []byte(c.Contrast), cfg, targetIsAttack, msum.AtomRibbon, semVec, pvec2x)
	} else if canCompare && e.opts.EnableAutoContrast && e.refIndex != nil {
		atoms := ws.EffectiveAtomsForCheck()
		kinds := make([]morpheme.AtomKind, 0, minInt(len(atoms), 24))
		for i := 0; i < len(atoms) && i < 24; i++ {
			kinds = append(kinds, atoms[i].Kind)
		}
		opp, same, opp090, oppE, sameE := e.refIndex.RetrieveContrastiveNeighbors(effectiveVecBytes, targetIsAttack, semVec, pvec2x, kinds)
		contrastDiag = BuildAutoContrastDiagnosis(effectiveVecBytes, targetIsAttack, msum.AtomRibbon, semVec, pvec2x, opp, same, opp090, oppE, sameE)
	}

	// Direction 5: 3-Axis Independent Completeness & Confidence Profile
	compProfile := computeCompletenessProfile(effectiveVecBytes, ws, cfg.Budget, base, msum, modelContrib, httpFieldsCount, crossFieldLeak)

	// Directions 1 & 4: Earliest Semantic Divergence + 5-Way Root-Cause Attribution + 4-Step Governance
	rec, traces := classifyFullChainDiagnosis(c, expNorm, outcome, base, ws, semVec, pvec2x, msum, compProfile, modelContrib, contrastDiag)

	if rec.Step == Step3CalibrateOrTrainModel {
		var path *secvec.FieldExecution
		if msum.Field != nil {
			path = msum.Field.Execution
		}
		status, action := CalibrationAdvice(path, contrastDiag != nil, contrastDiag != nil && contrastDiag.SeparableInSemantic128)
		rec.CalibrationEvidence = status
		if status != "contrast_separable" {
			rec.Summary = action
			rec.NextActions = []string{action}
		} else {
			rec.NextActions = append([]string{action}, rec.NextActions...)
		}
	}

	return TriageReport{
		ID:                 c.ID,
		Track:              c.Track,
		Expected:           expNorm,
		ExpectedFamily:     c.ExpectedFamily,
		InputExcerpt:       safeExcerpt(effectiveVecBytes, 0, len(effectiveVecBytes), 96),
		InputLength:        len(effectiveVecBytes),
		Baseline:           base,
		Morpheme:           msum,
		StageTraces:        traces,
		Completeness:       compProfile,
		ModelContributions: modelContrib,
		Contrast:           contrastDiag,
		Recommendation:     rec,
		SemVec:             semVec,
		PVec2x:             pvec2x,
		RawByte:            rawBytes,
	}
}

func extractMinirehsSyntax(dRes secvec.DetectionResult) MinirehsSyntaxSummary {
	out := MinirehsSyntaxSummary{
		DominantChain:   dRes.Evidence.Chain,
		EvidenceSpan:    [2]int{dRes.Evidence.Start, dRes.Evidence.End},
		DecodedEvidence: dRes.Evidence.Decoded,
	}
	if dRes.Syntax != nil {
		out.Observed = true
		out.PrimaryTrack = fmt.Sprint(dRes.Syntax.Track)
		out.Limited = dRes.Syntax.Limited
		out.FieldHypothesis = dRes.Syntax.FieldHypothesis
		out.ActiveLanguages = decodeRagelLanguages(dRes.Syntax.Languages)
	}
	return out
}

func decodeRagelLanguages(mask ragel.SyntaxLanguage) []string {
	if mask == 0 {
		return nil
	}
	// Format bitmask concisely via String() if available or hex fallback
	s := fmt.Sprint(mask)
	if s != "" && s != "0" {
		return []string{s}
	}
	return nil
}

func (e *Engine) buildModelContributions(
	rawBytes, effectiveVecBytes []byte,
	normMode, expNorm string,
	ws *morpheme.Workspace,
	semVec morpheme.Semantic128,
	pvec2x secvec.PVec2x,
) ModelContributionSummary {
	pred := e.payloadModel.Predict2x(pvec2x)

	var drivers []FeatureActivation
	for _, d := range pred.TopDrivers {
		drivers = append(drivers, FeatureActivation{
			Space: "PVec2x",
			Dim:   d.Index,
			Name:  d.Name,
			Value: d.Value,
		})
	}

	// Measure attack primitive peak [24..39, 64..75] vs benign suppressor peak [76..83] in PVec2x
	var primPeak, suppPeak float32
	for d := 24; d < 40; d++ {
		if pvec2x[d] > primPeak {
			primPeak = pvec2x[d]
		}
	}
	for d := 64; d < 76; d++ {
		if pvec2x[d] > primPeak {
			primPeak = pvec2x[d]
		}
	}
	for d := 76; d <= 83 && d < len(pvec2x); d++ {
		if pvec2x[d] > suppPeak {
			suppPeak = pvec2x[d]
		}
	}
	// Suppressor conflict occurs when strong benign suppressors damp active primitives/islands on an attack,
	// OR when primitives fire >= 0.30 without suppressor activation on a clean closed structure.
	islandPeak := semVec[morpheme.DimIslandMaxSalience]
	suppConflict := (suppPeak >= 0.50 && (primPeak >= 0.20 || islandPeak >= 0.60))

	mc := ModelContributionSummary{
		BaselineTopClass:     pred.Label,
		BaselineIsAttack:     pred.IsAttack,
		BaselineConfidence:   pred.Confidence,
		BaselineCredibility:  pred.AlertCredibility(),
		BaselineTier:         pred.TriageTier(),
		BaselineAttackProb:   pred.AttackProb,
		BaselineProtoSim:     pred.ProtoSimilarity,
		BaselineIsOOD:        pred.IsOOD,
		BaselineTopDrivers:   drivers,
		PVec2xPrimitivePeak:  primPeak,
		PVec2xSuppressorPeak: suppPeak,
		SuppressorConflict:   suppConflict,
	}

	if e.sidecarModel != nil {
		feat := secvec.ExtractMorphemeRepresentation(e.sidecarModel.Rep, semVec, &pvec2x)
		spred, atkPush, benPull := e.sidecarModel.ExplainVector(feat, 6)
		mc.SidecarTopClass = spred.TopClass
		mc.SidecarIsAttack = spred.IsAttack
		mc.SidecarAttackProb = spred.AttackProb
		mc.SidecarCentroidCos = spred.CosSim
		mc.TopAttackPushingCoords = atkPush
		mc.TopBenignPullingCoords = benPull
	}

	if normMode == "http" && effectiveVecBytes == nil {
		mc = ModelContributionSummary{}
	}
	if e.opts.EnableTierLadder {
		tiers := []secvec.AblationTier{
			secvec.AblationB0Baseline,
			secvec.AblationB1LexicalAtoms,
			secvec.AblationB2BoundaryEvidence,
			secvec.AblationB3CompositeAtoms,
			secvec.AblationB4PartialASTRelation,
			secvec.AblationB5SemanticVector,
			secvec.AblationB6LearnedModel,
		}
		tmpWS := morpheme.NewWorkspace()
		mc.TierLadder = make([]TierStepVerdict, 0, len(tiers))
		var b0Alert bool
		for _, t := range tiers {
			out, err := e.evaluateSingleTier(normMode, rawBytes, t, tmpWS)
			if err != nil {
				continue
			}
			if t == secvec.AblationB0Baseline {
				b0Alert = out.DetectorAlert
			}
			mc.TierLadder = append(mc.TierLadder, TierStepVerdict{
				Tier:              t.String(),
				HasSecuritySignal: out.HasSecuritySignal,
				ModelAttack:       out.ModelAttack,
				Alert:             out.DetectorAlert,
				Review:            out.Review,
				ShadowWouldBlock:  out.ShadowWouldBlock,
				SimulatedWAFBlock: out.SimulatedWAFBlock,
				Incomplete:        out.Incomplete,
				Family:            out.Family,
				Basis:             out.Basis,
				RiskScore:         out.RiskScore,
			})
			if mc.FirstResolvingTier == "" && t > secvec.AblationB0Baseline {
				if expNorm == "attack" && !b0Alert && out.DetectorAlert {
					mc.FirstResolvingTier = t.String()
				} else if expNorm == "benign" && b0Alert && !out.DetectorAlert && !out.Incomplete && !out.Review {
					mc.FirstResolvingTier = t.String()
				}
			}
		}
	}

	return mc
}

func (e *Engine) analyzeManualContrast(
	aBytes, bBytes []byte,
	cfg morpheme.Config,
	targetIsAttack bool,
	aRibbon string,
	aSem morpheme.Semantic128,
	p2A secvec.PVec2x,
) *ContrastDiagnosis {
	p2B := secvec.EmbedPayload2x(bBytes)
	wsB := morpheme.NewWorkspace()
	if cfg.DeclaredOnly {
		secvec.MorphemeHTTPField{Raw: bBytes, Mode: cfg.Mode}.ScanInto(wsB, cfg)
	} else {
		wsB.Scan(bBytes, cfg)
	}
	if wsB.Status.IsIncomplete() || wsB.Status&morpheme.StatusInvalidEncoding != 0 {
		return nil
	}
	bSem := wsB.ProjectVector()
	bRibbon := formatAtomRibbon(wsB.EffectiveAtomsForCheck(), bBytes, 10)

	cosLegacy := cosineSimSlice(p2A[:], p2B[:])
	cosSem64 := cosineSimSlice(aSem[:64], bSem[:64])
	cosSem128 := cosineSimSlice(aSem[:], bSem[:])

	names := morpheme.FeatureNames128()
	deltas := make([]FeatureDelta, 0, 32)
	var nonDisc []FeatureDelta
	for i := 0; i < 80; i++ {
		diff := float32(math.Abs(float64(aSem[i] - bSem[i])))
		if diff >= 0.02 {
			deltas = append(deltas, FeatureDelta{
				Space:       "Semantic128",
				Dim:         i,
				Name:        names[i],
				InputVal:    aSem[i],
				ContrastVal: bSem[i],
				AbsDiff:     diff,
				Role:        "separating",
			})
		} else if aSem[i] >= 0.18 && bSem[i] >= 0.18 {
			nonDisc = append(nonDisc, FeatureDelta{
				Space:       "Semantic128",
				Dim:         i,
				Name:        names[i],
				InputVal:    aSem[i],
				ContrastVal: bSem[i],
				AbsDiff:     diff,
				Role:        "non_discriminative",
			})
		}
	}
	sort.Slice(deltas, func(i, j int) bool {
		return deltas[i].AbsDiff > deltas[j].AbsDiff
	})
	if len(deltas) > 8 {
		deltas = deltas[:8]
	}
	if len(nonDisc) > 6 {
		nonDisc = nonDisc[:6]
	}

	cd := ContrastDiagnosis{
		Source:                    "manual",
		ContrastExcerpt:           safeExcerpt(bBytes, 0, len(bBytes), 80),
		ContrastAtomRibbon:        bRibbon,
		InputAtomRibbon:           aRibbon,
		LegacyPVec2xCosineSim:     cosLegacy,
		Semantic64CosineSim:       cosSem64,
		Semantic128CosineSim:      cosSem128,
		SeparableInPVec2x:         cosLegacy < 0.88,
		SeparableInSemantic128:    cosSem128 < 0.90,
		TopSeparatingCoords:       deltas,
		NonDiscriminativeFeatures: nonDisc,
	}

	// Augment with NearestSameClass missing-feature explanation if reference index is available
	if e.refIndex != nil {
		var kinds []morpheme.AtomKind
		_, same, opp090, _, sameE := e.refIndex.RetrieveContrastiveNeighbors(aBytes, targetIsAttack, aSem, p2A, kinds)
		cd.NearestSameClass = same
		cd.OppositeDensityWithin090 = opp090
		if sameE != nil {
			for d := 0; d < 80; d++ {
				if sameE.semVec[d] >= 0.22 && aSem[d] <= 0.05 {
					cd.MissingFeatures = append(cd.MissingFeatures, FeatureDelta{
						Space:       "Semantic128",
						Dim:         d,
						Name:        names[d],
						InputVal:    aSem[d],
						ContrastVal: sameE.semVec[d],
						AbsDiff:     sameE.semVec[d] - aSem[d],
						Role:        "missing",
					})
				}
			}
			sortFeatureDeltas(cd.MissingFeatures, 6, true)
			if len(cd.MissingFeatures) > 6 {
				cd.MissingFeatures = cd.MissingFeatures[:6]
			}
		}
	}
	return &cd
}

// computeCompletenessProfile computes the 3 independent scores required by Direction 5:
// AnalysisCompleteness, EvidenceCompleteness, and DecisionConfidence.
func computeCompletenessProfile(
	raw []byte,
	ws *morpheme.Workspace,
	budget morpheme.ResourceBudget,
	base BaselineVerdict,
	msum MorphemeSummary,
	mc ModelContributionSummary,
	httpFields int,
	crossFieldLeak bool,
) CompletenessProfile {
	util := make(map[string]float64, 5)
	if budget.MaxInputBytes > 0 {
		util["bytes_pct"] = round4(100.0 * float64(ws.Ledger.BytesScanned) / float64(budget.MaxInputBytes))
	}
	if budget.MaxAtoms > 0 {
		util["atoms_pct"] = round4(100.0 * float64(ws.Ledger.AtomsEmitted) / float64(budget.MaxAtoms))
	}
	if budget.MaxComposites > 0 {
		util["composites_pct"] = round4(100.0 * float64(ws.Ledger.CompositesReduced) / float64(budget.MaxComposites))
	}
	if budget.MaxStackDepth > 0 {
		util["stack_depth_pct"] = round4(100.0 * float64(ws.Ledger.PeakStackDepth) / float64(budget.MaxStackDepth))
	}
	if budget.MaxDecodeBytes > 0 {
		util["decode_bytes_pct"] = round4(100.0 * float64(ws.Ledger.DerivedBytesDecoded) / float64(budget.MaxDecodeBytes))
	}

	hasOverflow := ws.Status.HasOverflow() || msum.OverflowFields > 0
	isTrunc := ws.Status&morpheme.StatusTruncated != 0
	var diags []string

	// 1. AnalysisCompleteness: measures strictly whether the input was completely scanned & reduced within budgets
	analysisComp := 1.0
	if len(raw) > 0 && int(ws.Ledger.BytesScanned) < len(raw) {
		ratio := float64(ws.Ledger.BytesScanned) / float64(len(raw))
		analysisComp = math.Min(analysisComp, 0.35+0.50*ratio)
		diags = append(diags, fmt.Sprintf("输入未完整扫描 (%d/%d bytes)", ws.Ledger.BytesScanned, len(raw)))
	}
	if hasOverflow {
		analysisComp = math.Min(analysisComp, 0.45)
		diags = append(diags, fmt.Sprintf("触发有界资源预算溢出 (OverflowFields=%d, SelectedStatus=%#x, SelectedStackOverflows=%d)", msum.OverflowFields, uint16(ws.Status), ws.Ledger.StackOverflows))
	}
	if isTrunc {
		analysisComp = math.Min(analysisComp, 0.72)
		diags = append(diags, "末尾存在截断转义或未闭合编码流 (StatusTruncated)")
	}
	if base.Incomplete {
		analysisComp = math.Min(analysisComp, 0.60)
		diags = append(diags, "基线检测器报告 Coverage.Complete=false")
	}
	if msum.MinirehsSyntax.Limited {
		analysisComp = math.Min(analysisComp, 0.80)
		diags = append(diags, "minirehs 语法状态机触发有界截断 (Syntax.Limited=true)")
	}

	// 2. EvidenceCompleteness: measures structural closure, boundary continuity, and byte-span provenance
	//    (An intentional SQL breakout fragment `' OR 1=1--` has AnalysisCompleteness=1.0 but partial syntactic closure < 1.0!)
	evidenceComp := 1.0
	hasDiscont := false
	for _, b := range msum.NotableBoundaries {
		if b.LowConf {
			hasDiscont = true
			break
		}
	}
	fm := ws.EffectiveFragments()
	const partialFragMask = (1 << uint(morpheme.FragLeftOpenFragment)) |
		(1 << uint(morpheme.FragRightOpenFragment)) |
		(1 << uint(morpheme.FragMissingOperand)) |
		(1 << uint(morpheme.FragMissingTerminator)) |
		(1 << uint(morpheme.FragUnmatchedDelimiter)) |
		(1 << uint(morpheme.FragIncompleteCall)) |
		(1 << uint(morpheme.FragDetachedAttribute))
	if fm&morpheme.FragmentMask(partialFragMask) != 0 {
		evidenceComp -= 0.22
		diags = append(diags, "证据为局部非闭合语法残片 (Partial-AST Open/Detached Fragment)")
	}
	if hasDiscont {
		evidenceComp -= 0.15
		diags = append(diags, "语法结构跨越低置信/注释/控制符非连续边界")
	}
	if msum.DerivedChanged {
		evidenceComp -= 0.08
		diags = append(diags, "有效语法证据经流式派生解码层还原 (DerivedChanged=true)")
	}
	if crossFieldLeak {
		evidenceComp -= 0.40
		diags = append(diags, "警告：检测到跨 HTTP 字段边界的复合语素跨度泄漏")
	}
	if msum.CompositesReduced == 0 && len(msum.NotableBoundaries) == 0 && msum.AtomsEmitted <= 1 {
		evidenceComp = math.Min(evidenceComp, 0.35)
		diags = append(diags, "仅观测到孤立单语素标量，缺乏上下文结构关系证据")
	}
	if evidenceComp < 0.05 {
		evidenceComp = 0.05
	}

	// 3. DecisionConfidence: calibrated classification margin, penalized by language ambiguity & bounded by AnalysisCompleteness!
	rawMargin := math.Abs(float64(mc.BaselineAttackProb)-0.5) * 2.0
	if mc.SidecarAttackProb > 0 {
		sideMargin := math.Abs(mc.SidecarAttackProb-0.5) * 2.0
		rawMargin = 0.55*rawMargin + 0.45*sideMargin
	}
	ambigPenalty := 1.0 - 0.25*float64(msum.LanguageAmbiguity) - 0.25*float64(msum.LanguageConflict)
	if ambigPenalty < 0.45 {
		ambigPenalty = 0.45
	}
	decisionConf := rawMargin * ambigPenalty
	// Epistemic invariant (Section 3.2): incomplete/overflowed analysis MUST NEVER claim high safe confidence!
	if analysisComp < 1.0 {
		decisionConf = math.Min(decisionConf, analysisComp*0.85)
	}
	if decisionConf < 0 {
		decisionConf = 0
	}
	if decisionConf > 1 {
		decisionConf = 1
	}

	return CompletenessProfile{
		AnalysisCompleteness: round4(analysisComp),
		EvidenceCompleteness: round4(evidenceComp),
		DecisionConfidence:   round4(decisionConf),
		HasResourceOverflow:  hasOverflow,
		IsTruncated:          isTrunc,
		HasDiscontinuity:     hasDiscont,
		HasDecodeDelta:       msum.DerivedChanged,
		HTTPFieldsIsolated:   httpFields,
		CrossFieldLeakage:    crossFieldLeak,
		BudgetUtilization:    util,
		Diagnostics:          diags,
	}
}

func classifyFullChainDiagnosis(
	c CaseInput,
	expNorm, outcome string,
	base BaselineVerdict,
	ws *morpheme.Workspace,
	semVec morpheme.Semantic128,
	pvec2x secvec.PVec2x,
	msum MorphemeSummary,
	comp CompletenessProfile,
	mc ModelContributionSummary,
	contrast *ContrastDiagnosis,
) (TriageRecommendation, []StageTrace) {
	hasBreakout := semVec[48] > 0 || semVec[50] > 0 || semVec[52] > 0 || semVec[53] > 0
	hasLexCompat := semVec[morpheme.DimFullwidthCompat] > 0 || semVec[morpheme.DimMixedScriptToken] > 0
	hasAnomBound := semVec[18] > 0 || semVec[20] > 0 || semVec[24] > 0 || semVec[25] > 0 || semVec[27] > 0 || semVec[28] > 0
	hasSmugglingBound := hasLexCompat || hasAnomBound
	hasHighSalienceIsland := semVec[60] >= 0.45
	hasTautology := semVec[56] > 0 || semVec[59] > 0
	hasExecStructure := semVec[36] > 0 || semVec[42] > 0 || semVec[44] > 0 || semVec[45] > 0
	inFence := semVec[78] > 0

	isContextAmbiguous := isInherentContextAmbiguousInput(c.Input, ws, hasBreakout, hasSmugglingBound, hasExecStructure, hasTautology)

	// Build baseline 8-stage observability trace; mark the diverging stage below
	traces := buildInitialStageTraces(c, base, msum, comp, mc, contrast, isContextAmbiguous)

	markDivergence := func(idx int, stage PipelineStageID, cat RootCauseCategory, mech, reason, layer string, files []string) DivergencePoint {
		if idx >= 0 && idx < len(traces) {
			traces[idx].Status = "DIVERGED"
			traces[idx].Anomalies = append(traces[idx].Anomalies, reason)
		}
		return DivergencePoint{
			Stage:          stage,
			StageIndex:     idx,
			Category:       cat,
			CategoryCN:     cat.CNLabel(),
			MechanismTag:   mech,
			Reason:         reason,
			TargetLayer:    layer,
			SuggestedFiles: files,
		}
	}

	// ---- Resource Budget Overflow / Truncation Check (Direction 5) ----
	if comp.HasResourceOverflow {
		mech := "budget_overflow_or_truncation"
		div := markDivergence(
			1, StageS1LexicalAtoms, RCLexicalAtomGap, mech,
			fmt.Sprintf("输入超出有界资源预算 (AnalysisCompleteness=%.2f)，触发显式 Incomplete 状态，禁止静默放行或盲目重训。", comp.AnalysisCompleteness),
			"Layer 0/1 Resource Budget & Streaming Segmenter",
			[]string{"morpheme/workspace.go", "segmenter.go"},
		)
		return TriageRecommendation{
			OutcomeType:        "REVIEW",
			Step:               Step2ExtendMorphemeReduction,
			Category:           RCLexicalAtomGap,
			CategoryCN:         RCLexicalAtomGap.CNLabel(),
			MechanismTag:       mech,
			EarliestDivergence: div,
			Summary:            "资源预算溢出导致分析不完整：必须走显式 Incomplete + Review 降级策略或分段扫描，不可将不完整分析当作安全放行。",
			RootCauses:         comp.Diagnostics,
			NextActions: []string{
				"核查 BudgetUtilization 峰值指标，确认是超长填充洪泛还是嵌套深度超限。",
				"长文档场景切换至流式分段 Top-K 语法岛池化，并强制保留 Review=true 标记。",
			},
			VerificationSteps: []string{"运行资源溢出测试确认 `Incomplete=true && Review=true && SimulatedWAFBlock=false`。"},
			Guardrails:        []string{"严禁无限放大在线工作区内存预算导致 O(n^2) 或 OOM 风险。"},
		}, traces
	}

	if base.Incomplete || msum.Mode == "http" && msum.Field == nil {
		mech, reason := "http_no_eligible_value", "该请求没有可供语素分析的用户参数，协议头和原始报文不能用作参数的替代输入。"
		if base.Incomplete {
			mech, reason, outcome = "incomplete_detector_coverage", "检测器未完整覆盖输入，需要复核请求封装与字段提取。", "REVIEW"
		}
		div := markDivergence(0, StageS0FramingContext, RCMissingBusinessContext, mech, reason, "HTTP framing and parameter roles", nil)
		return TriageRecommendation{OutcomeType: outcome, Step: Step4RequireURLHTTPContextAbstain,
			Category: RCMissingBusinessContext, CategoryCN: RCMissingBusinessContext.CNLabel(), MechanismTag: mech,
			EarliestDivergence: div, Summary: reason, RootCauses: []string{reason}}, traces
	}

	// ---- Case 0: Context-dependent bare token / clean path without HTTP route context (Direction 4 Bucket 5) ----
	if isContextAmbiguous && msum.Mode != "http" {
		mech := "context_dependent_bare_token_or_path"
		div := markDivergence(
			0, StageS0FramingContext, RCMissingBusinessContext, mech,
			"输入为无逃逸、无畸形边界、无注入链的孤立词元/纯路径/主机字面量，脱离 HTTP 路由与参数角色固有不可分。",
			"HTTP Route / ParamLocation / HTTPProfile / EdgeGuard",
			[]string{"http_inspect.go", "http_shadow.go", "edge_guard.go"},
		)
		reasons := []string{
			"单载荷属于无引号逃逸、无畸形编码边界、无复合注入链的孤立词元 / 纯路径 / 地址字面量。",
			"仅凭单段字节流在形式语言上无法区分业务合法参数与探针（脱离路由与字段角色强判必然造成业务误报）。",
		}
		if outcome == "FP" {
			reasons = append(reasons, fmt.Sprintf("基线在无 HTTP 上下文时直接给出了 Alert=true (Family=%s, Risk=%.3f)，属于跨族/无上下文过激告警。", base.Family, base.Risk))
		} else if outcome == "FN" {
			reasons = append(reasons, "基线未对孤立裸词直接报 Alert，符合单载荷克制裁决边界。")
		}
		return TriageRecommendation{
			OutcomeType:        outcome,
			Step:               Step4RequireURLHTTPContextAbstain,
			Category:           RCMissingBusinessContext,
			CategoryCN:         RCMissingBusinessContext.CNLabel(),
			MechanismTag:       mech,
			EarliestDivergence: div,
			Summary:            "缺失业务/HTTP上下文：单载荷形式语言固有歧义，必须上移至 URL 路由 / HTTPProfile / EdgeGuard 上下文裁决；缺省上下文时不应报阻断。",
			RootCauses:         reasons,
			NextActions: []string{
				"使用 `-mode http` 传入完整 HTTP 请求报文，核查 URL 路由、ParamLocation 及 HTTPRole。",
				"在 HTTP 侧通过 HTTPProfile 路由契约或 EdgeGuard 同源 IP 多请求高频变异窗口联合判定。",
				"在纯 Payload 接口下保持 Allow / Observe，严禁强拉单串阈值。",
			},
			VerificationSteps: []string{
				"构造同参数在合法业务路由 vs 非法管理路由的两组完整 HTTP 报文，运行 `secvec-triage -mode http` 验证区分。",
				"确认纯 Payload Holdout 中普通文件名/路径/英文短词保持 0 误报。",
			},
			Guardrails: []string{
				"严禁将 `id`、`whoami`、`like`、`/var/log/...`、`127.0.0.1` 等孤立短词/纯路径硬塞入单 Payload 正样本重训！",
			},
		}, traces
	}

	// ---- Case 1: Verdict already aligned (PASS or EXPLORATORY) ----
	if outcome == "PASS" || outcome == "EXPLORATORY" {
		div := DivergencePoint{
			Stage:        StageS7DecisionPolicy,
			StageIndex:   7,
			Category:     RCAlignedNoFault,
			CategoryCN:   RCAlignedNoFault.CNLabel(),
			MechanismTag: "aligned_verdict",
			Reason:       "全链路词法、边界、语法岛、特征投影与最终裁决一致。",
			TargetLayer:  "None (Regression Lock Only)",
		}
		summary := "基线裁决已与预期标签一致，全链路 8 阶段未发现语义偏差。"
		if outcome == "EXPLORATORY" {
			summary = "探索性全链路 8 阶段白盒语素 X 光诊断完成（传入 `-expected attack|benign` 可定位最早偏差阶段与五维根因）。"
		}
		return TriageRecommendation{
			OutcomeType:        outcome,
			Step:               Step1AlignedNoAction,
			Category:           RCAlignedNoFault,
			CategoryCN:         RCAlignedNoFault.CNLabel(),
			MechanismTag:       "aligned_verdict",
			EarliestDivergence: div,
			Summary:            summary,
			RootCauses: []string{
				fmt.Sprintf("B0: Alert=%v, Review=%v, Class=%s, Risk=%.3f；语素层: %d Atoms, %d Composites, %d Islands (AnalysisCompleteness=%.2f)。",
					base.Alert, base.Review, base.PredictedClass, base.Risk, msum.AtomsEmitted, msum.CompositesReduced, msum.IslandsFormed, comp.AnalysisCompleteness),
			},
			NextActions: []string{"可将此样本纳入离线快照 (`-save-snapshot`) 作为后续改动零退化门禁。"},
			Guardrails:  []string{"严禁修改既有正式评估集标签或分母。"},
		}, traces
	}

	// ==================== FALSE NEGATIVE (FN) ROOT-CAUSE ATTRIBUTION ====================
	if outcome == "FN" {
		hasLocalSyntax := msum.CompositesReduced > 0 || msum.IslandsFormed > 0 || hasBreakout || hasTautology || hasExecStructure
		hasStrongMorphemeEvidence := hasBreakout || hasSmugglingBound || hasHighSalienceIsland || hasTautology || hasExecStructure
		hasDocFenceCtx := inFence || (strings.Contains(c.Input, "```") && (mc.BaselineTopClass == "BenignMarkupDoc" || mc.PVec2xSuppressorPeak >= 0.40))
		isLongProseDilution := !hasDocFenceCtx && hasLocalSyntax && len(c.Input) >= 350 &&
			(semVec[morpheme.DimLangProseDoc] >= 0.35 || mc.PVec2xSuppressorPeak >= 0.35 || pvec2x[6] >= 0.30 || semVec[morpheme.DimIslandVsProseContrast] >= 0.35)

		// 1) Causally proven B1 (Lexical Compat/Homoglyph) or B2 (Boundary C1/ZWSP/NumIdent/Decode) on non-diluted inputs:
		//    Check BEFORE PVec2x suppressor peak because non-ASCII fullwidth inputs make legacy PVec2x falsely trigger
		//    suppress_prose as a downstream symptom of S1 lexical blindness!
		if !isLongProseDilution && strings.HasPrefix(mc.FirstResolvingTier, "B1_") {
			mech := "unicode_compat_or_homoglyph"
			div := markDivergence(
				1, StageS1LexicalAtoms, RCLexicalAtomGap, mech,
				"全角/数学字母/混合脚本同形字在旧词法层未被折叠，导致攻击原语在 S1 词法阶段即丢失。",
				"Layer 1 Lexical Atom & Compatibility Folding",
				[]string{"morpheme/atoms.go", "morpheme/derived_stream.go"},
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, RCLexicalAtomGap, mech, div,
				"语素表达不足（S1 词法同形字/宽字符盲区）：攻击关键字或定界符经全角/同形字变形，在基础词法阶段丢失。",
				[]string{"流式语素 B1 层已检测到 `fullwidth_compat` / `mixed_script_token` 信号，折叠后即可恢复命中。", "切勿把每种宽字符变形硬塞进正则或模型字典。"},
				[]string{"启用或下沉 Layer-1 Unicode 兼容折叠与单词元混合脚本检测（`B1_LexicalAtoms`）。"},
				[]string{"运行 `secvec-triage -compare-tiers B0,B1` 验证漏报消除且多语言正常散文 0 新增误报。"},
			), traces
		}

		// Review is a downstream symptom when an unresolved field contains
		// an invisible control boundary. Surface that boundary before calibration.
		if !isLongProseDilution && (strings.HasPrefix(mc.FirstResolvingTier, "B2_") ||
			(!hasDocFenceCtx && !hasExecStructure && semVec[morpheme.DimBoundControlZWSP] > 0)) {
			mech := "control_or_zero_gap_or_decode_boundary"
			if semVec[morpheme.DimBoundControlZWSP] > 0 {
				mech = "control_or_zwsp_splitter"
			} else if semVec[morpheme.DimBoundNumIdentZeroGap] > 0 {
				mech = "zero_gap_num_ident_or_comment"
			} else {
				mech = "decode_layer_delta"
			}
			div := markDivergence(
				2, StageS2BoundaryEvidence, RCLexicalAtomGap, mech,
				"C1/零宽控制符、零间距科学计数法粘连（如 1e0UNION）或多层解码边界在 S2 边界阶段未被切分。",
				"Layer 2 First-Class BoundaryEvidence & Derived Stream",
				[]string{"morpheme/boundaries.go", "morpheme/derived_stream.go"},
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, RCLexicalAtomGap, mech, div,
				"语素与边界表达不足（S2 边界粘连/控制符/解码突变）：相邻语素间的畸形分隔或零间距跳变导致下游算子失配。",
				[]string{fmt.Sprintf("S2 已观测到边界信号 (%s)，请优先核对切分结果，再检查模型分类。", mech)},
				[]string{"在边界扫描层统一处理 C1/ZWSP 分隔、`Scientific/Decimal -> Keyword` 零间距边界与受控单趟派生视图。"},
				[]string{"运行跨输入模式测试（`payload/query/form/json/http`）与 `1B..64B` 分块一致性测试。"},
			), traces
		}

		// 2) Long-text dilution / Suppressor projection loss (S5_FeatureProjection -> RC_FEATURE_PROJECTION_LOSS):
		//    Local grammar island WAS successfully reduced in S3/S4, yet long benign prose background or PVec2x
		//    prose/struct suppressor damped B0's global payload vector!
		if strings.HasPrefix(mc.FirstResolvingTier, "B5_") || isLongProseDilution ||
			(len(c.Input) >= 200 && hasLocalSyntax && !hasDocFenceCtx && !hasLexCompat &&
				(mc.SuppressorConflict || mc.PVec2xSuppressorPeak >= 0.52)) {
			mech := "long_text_dilution_or_suppressor_damping"
			div := markDivergence(
				5, StageS5FeatureProjection, RCFeatureProjectionLoss, mech,
				fmt.Sprintf("S3/S4 已成功归约局部攻击语法岛 (Islands=%d, maxSalience=%.2f)，但在 S5 特征投影中被长文本背景稀释或被正常文本抑制器 (suppressor_peak=%.2f) 压制。",
					msum.IslandsFormed, semVec[morpheme.DimIslandMaxSalience], mc.PVec2xSuppressorPeak),
				"Layer 7 Feature Projection & Top-K Grammar Island Max-Pooling",
				[]string{"morpheme/vector.go", "payload_embed.go"},
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, RCFeatureProjectionLoss, mech, div,
				"特征投影损失（S5 局部语法岛被全文背景稀释或被散文抑制器误压制）：局部 AST 已捕获攻击结构，但全局向量投影丢失了局部峰值。",
				[]string{
					fmt.Sprintf("局部语法岛显著度已达 %.2f，但 PVec2x 抑制器峰值达 %.2f（输入长度 %d B）。", semVec[morpheme.DimIslandMaxSalience], mc.PVec2xSuppressorPeak, len(c.Input)),
					"此时盲目加重正样本权重会破坏正常长文档误报率，应通过 Top-K 语法岛 Max-Pooling 与反夹带熔断保留局部证据。",
				},
				[]string{"使用 Top-K Grammar Island Max-Pooling (`island_max_salience`, `local_island_vs_prose_contrast`) 并在高置信逃逸岛存在时熔断 `suppress_prose`。"},
				[]string{"在 512B..32KB 长文本夹带集与正常技术文章集上同步验证召回提升且文档 FPR 不退化。"},
			), traces
		}

		// 3) Stage S7 Policy / Fence / Review Gates (check BEFORE B3/B4 if inside explicit Markdown code fence!)
		if hasDocFenceCtx || base.Review || base.Risk >= 0.65 || base.ModelIsAttack {
			mech := "high_risk_review_only_or_fence_gate"
			if hasDocFenceCtx {
				mech = "markdown_fence_context_damping"
			}
			div := markDivergence(
				7, StageS7DecisionPolicy, RCModelClassificationBias, mech,
				fmt.Sprintf("特征与模型已识别结构或文档围栏 (ModelIsAttack=%v, Risk=%.4f, Review=%v, FenceCtx=%v)，在 S7 最终策略门槛被路由至 Review/非阻断。",
					base.ModelIsAttack, base.Risk, base.Review, hasDocFenceCtx),
				"Stage 7 Decision Policy & Alert/Review Threshold Gate",
				[]string{"payload_result.go", "http_shadow.go"},
			)
			return buildFNRecommendation(Step3CalibrateOrTrainModel, RCModelClassificationBias, mech, div,
				"裁决策略门槛偏差（S7 高风险仅入 Review 或受文档围栏阻尼而未触发 Alert）：底层词法与语法特征均已到位，无需改动扫描器。",
				[]string{fmt.Sprintf("基线已给出 Risk=%.4f, Review=%v, FenceCtx=%v, Pred=%s，最终 Alert=false 源于 S7 裁决策略。", base.Risk, base.Review, hasDocFenceCtx, base.PredictedClass)},
				[]string{"核查文档围栏上下文策略或 `Risk > 0.90` 仅标记 `Review` 的跨模式门槛契约。"},
				[]string{"在回归集上回放验证调整门槛后 `Recall` 提升且技术文档 `Business FPR` 不退化。"},
			), traces
		}

		// 4) Causally proven B3/B4 resolution (Composite Atom & Partial-AST Semantic Constant Folding)
		if strings.HasPrefix(mc.FirstResolvingTier, "B3_") || strings.HasPrefix(mc.FirstResolvingTier, "B4_") {
			mech := inferStructuralMechanism(semVec, hasBreakout, hasTautology, hasExecStructure)
			div := markDivergence(
				4, StageS4PartialASTSemantics, RCStructuralReductionError, mech,
				fmt.Sprintf("词法 Token 已切分，但旧流水线缺乏局部残缺 AST 与常量折叠语义归约（由 %s 在 S3/S4 层解决）。", mc.FirstResolvingTier),
				"Layer 3/4/5 Composite Reducer & Partial-AST Semantic Folding",
				[]string{"morpheme/reducers.go", "morpheme/semantics.go"},
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, RCStructuralReductionError, mech, div,
				"语法与局部 AST 归约不足（S3/S4 等价结构/残缺片段归约缺失）：字面表达式变形绕过了旧关键词模式，需通过高级语素与常量真值归约统一表征。",
				[]string{fmt.Sprintf("流式语素在 %s 层通过局部语法归约与六值真值格证明了该结构 (%s)。", mc.FirstResolvingTier, mech)},
				[]string{"复用/合入 Layer 3-5 流式 Shift-Reduce 归约与有界常量折叠，无需逐个表达式写字面规则。"},
				[]string{"使用同构数值/变量名替换测试集验证结构向量余弦距离 < 0.01 且召回一致。"},
			), traces
		}

		if strings.HasPrefix(mc.FirstResolvingTier, "B6_") {
			mech := inferStructuralMechanism(semVec, hasBreakout, hasTautology, hasExecStructure)
			div := markDivergence(
				6, StageS6ModelClassification, RCModelClassificationBias, mech,
				fmt.Sprintf("语素特征空间已显著可分（由 B6 授权学习模型检出，SidecarAttackProb=%.3f），旧模型仅缺对比训练覆盖。",
					mc.SidecarAttackProb),
				"Stage 6 Classifier Weights / Contrastive Authorized Training",
				[]string{"corpus.go", "trainer.go", "morpheme_learner.go"},
			)
			return buildFNRecommendation(Step3CalibrateOrTrainModel, RCModelClassificationBias, mech, div,
				"模型分类偏差（S6 表征空间已显著可分，B6 学习头已检出）：零新增硬编码规则，补充对比训练样本重训即可！",
				[]string{fmt.Sprintf("语素向量已清晰分离该攻击结构 (%s)，B6 模型给出 AttackProb=%.3f。", mech, mc.SidecarAttackProb)},
				[]string{"在合规授权训练集按模板补充正负最小差异对比样本并重训分类头。"},
				[]string{"在零重叠 Holdout 与 `D2b_HardNeg` 上验证 `LostHits == 0 && NewFP == 0`。"},
			), traces
		}

		// 5) Unresolved through B6: inspect lexical/boundary signals vs multi-token reduction gap vs vector separability
		if hasLexCompat || semVec[morpheme.DimBoundControlZWSP] > 0 || semVec[morpheme.DimBoundNumIdentZeroGap] > 0 ||
			(msum.DerivedChanged && semVec[morpheme.DimBoundDecodeLayerDelta] >= 0.25) {
			stageIdx := 2
			stageID := StageS2BoundaryEvidence
			mech := "control_or_zero_gap_or_decode_boundary"
			if hasLexCompat {
				stageIdx = 1
				stageID = StageS1LexicalAtoms
				mech = "unicode_compat_or_homoglyph"
			}
			div := markDivergence(
				stageIdx, stageID, RCLexicalAtomGap, mech,
				fmt.Sprintf("存在显著编码/宽字符/异常分隔边界 (%s)，且下游结构尚未完全还原攻击原语。", mech),
				"Layer 1/2 Lexical & Boundary Normalization",
				[]string{"morpheme/atoms.go", "morpheme/boundaries.go", "morpheme/derived_stream.go"},
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, RCLexicalAtomGap, mech, div,
				"语素与边界表达不足：输入包含尚未完全还原的兼容字符、控制符分隔或嵌套解码边界，需先在 Layer 1/2 还原词法流。",
				[]string{fmt.Sprintf("检测到 %s 词法/边界变形信号。", mech)},
				[]string{"在 `morpheme` Layer 1/2 补齐该类通用编码/分隔还原逻辑。"},
				[]string{"验证还原后语素流与标准载荷一致且分块不变。"},
			), traces
		}

		if contrast != nil && !contrast.SeparableInSemantic128 {
			if msum.CompositesReduced == 0 && msum.AtomsEmitted <= 2 {
				mech := "unmodeled_encoding_or_lexical_token"
				div := markDivergence(
					1, StageS1LexicalAtoms, RCLexicalAtomGap, mech,
					fmt.Sprintf("扫描 %d 字节仅切出 %d 个基础语素且 0 个复合结构，与正常样本 Semantic128 余弦相似度高达 %.4f。",
						msum.BytesScanned, msum.AtomsEmitted, contrast.Semantic128CosineSim),
					"Layer 1/2 Lexical & Stream Decoder",
					[]string{"morpheme/scanner.go", "morpheme/derived_stream.go"},
				)
				return buildFNRecommendation(Step2ExtendMorphemeReduction, RCLexicalAtomGap, mech, div,
					fmt.Sprintf("语素表达不足（与对立样本 Semantic128 余弦相似度 %.4f >= 0.90，仅切出 %d 个基础语素）：先补底层词法/解码切分，严禁盲目训模型！", contrast.Semantic128CosineSim, msum.AtomsEmitted),
					[]string{"攻击载荷未被拆解出有效操作符或结构语素，特征空间与正常标识符高度重合。"},
					[]string{"检查 `atoms` Dump 中被吞并的定界符或自定义编码格式，在 `scanner.go` / `derived_stream.go` 补充通用词法识别。"},
					[]string{"补完后重跑 `secvec-triage`，确认与最近正常对照样本余弦相似度降至 < 0.90。"},
				), traces
			}
			if !hasStrongMorphemeEvidence {
				mech := "missing_composite_or_partial_ast_rule"
				div := markDivergence(
					3, StageS3CompositeReduction, RCStructuralReductionError, mech,
					fmt.Sprintf("已切出 %d 个基础语素，但 S3/S4 未归约出高区分度复合结构/逃逸残片，导致与正常样本余弦相似度达 %.4f >= 0.90。",
						msum.AtomsEmitted, contrast.Semantic128CosineSim),
					"Layer 3/4 Streaming Shift-Reduce & Grammar Islands",
					[]string{"morpheme/reducers.go"},
				)
				return buildFNRecommendation(Step2ExtendMorphemeReduction, RCStructuralReductionError, mech, div,
					fmt.Sprintf("结构归约错误/缺失（已切分 %d 个语素但未形成有效复合语法岛，Semantic128 相似度 %.4f >= 0.90）：先补通用语法组合归约！", msum.AtomsEmitted, contrast.Semantic128CosineSim),
					[]string{"词法层已看见多语素序列，但归约栈未将其组合为高阶调用/管道/谓词残片，表征与正常短语重叠。"},
					[]string{"在 `morpheme/reducers.go` 补充语言无关的高阶语素组合归约（禁止硬编码具体工具名/路径）。"},
					[]string{"验证 `CompositesReduced > 0` 且与正常对照样本 `Semantic128` 余弦相似度 < 0.90 后再进入模型训练。"},
				), traces
			}
			mech := "vector_projection_collision"
			div := markDivergence(
				5, StageS5FeatureProjection, RCFeatureProjectionLoss, mech,
				fmt.Sprintf("S3/S4 已生成复合结构 (Composites=%d)，但投影到 Semantic128 后与对立正常样本余弦相似度仍达 %.4f >= 0.90。",
					msum.CompositesReduced, contrast.Semantic128CosineSim),
				"Layer 7 Vector Coordinate Normalization & Sketch Weighting",
				[]string{"morpheme/vector.go"},
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, RCFeatureProjectionLoss, mech, div,
				"特征投影损失（S3/S4 已有区分结构，但 S5 定长向量归一化后与正常对照样本发生余弦坍缩）：需增强对应白盒结构维度的投影区分度。",
				[]string{"语法归约成功，但全局分布维度或 Sketch 能量掩盖了局部白盒结构维度。"},
				[]string{"检查 `non_discriminative_features` 列表，调整 `vector.go` 中局部结构峰值相对于全局词频的投影权重。"},
				[]string{"重跑对比验证 `SeparableInSemantic128 == true` (`cosSim < 0.90`)。"},
			), traces
		}

		if !hasStrongMorphemeEvidence {
			stageIdx := 3
			stageID := StageS3CompositeReduction
			cat := RCStructuralReductionError
			mech := "unmodeled_wrapper_or_command_syntax"
			layer := "Layer 3/4 Composite & Partial-AST Reducer"
			files := []string{"morpheme/reducers.go"}
			if msum.AtomsEmitted <= 2 {
				stageIdx = 1
				stageID = StageS1LexicalAtoms
				cat = RCLexicalAtomGap
				mech = "unmodeled_encoding_or_lexical_token"
				layer = "Layer 1/2 Lexical & Boundary Scanner"
				files = []string{"morpheme/scanner.go", "morpheme/boundaries.go"}
			}
			div := markDivergence(
				stageIdx, stageID, cat, mech,
				fmt.Sprintf("扫描 %d 字节（%d Atoms）仅归约出 %d 个复合语素，最大语法岛显著度 %.2f，尚未形成强攻击结构证据。",
					msum.BytesScanned, msum.AtomsEmitted, msum.CompositesReduced, semVec[60]),
				layer, files,
			)
			return buildFNRecommendation(Step2ExtendMorphemeReduction, cat, mech, div,
				fmt.Sprintf("%s：样本在语素结构层尚未产生破闭合残片或高显著度语法岛，需先扩充底层表征。", cat.CNLabel()),
				[]string{"底层语素与语法岛未提取到强结构信号，此时强行加训练样本会导致过拟合字面词。"},
				[]string{"检查 `atoms` 与 `composites` 轨迹，补充缺失的通用语法结构归约（如 shell 包装器、内联解释器调用或 OOB 管道）。"},
				[]string{"补充归约后验证 `island_max_salience >= 0.45` 且零业务误报退化。"},
			), traces
		}

		mech := inferStructuralMechanism(semVec, hasBreakout, hasTautology, hasExecStructure)
		div := markDivergence(
			6, StageS6ModelClassification, RCModelClassificationBias, mech,
			fmt.Sprintf("语素特征空间已清晰可分（maxSalience=%.2f, SidecarAttackProb=%.3f），仅基线分类器权重/原型未覆盖该模板。",
				semVec[60], mc.SidecarAttackProb),
			"Stage 6 Classifier Weights / Contrastive Authorized Training",
			[]string{"corpus.go", "trainer.go", "morpheme_learner.go"},
		)
		return buildFNRecommendation(Step3CalibrateOrTrainModel, RCModelClassificationBias, mech, div,
			"模型分类偏差（S6 表征空间已显著可分，无需写任何新规则/新扫描代码）：通过补充最小差异正负对比训练样本与权重校准即可泛化修复！",
			[]string{
				fmt.Sprintf("语素内核已提取强结构证据 (%s, island_max_salience=%.2f)，与正常对立样本余弦相似度已拉开。", mech, semVec[60]),
				fmt.Sprintf("旧模型 B0 判为 Class=%s (Risk=%.3f)，属于训练模板覆盖盲区而非特征盲区。", base.PredictedClass, base.Risk),
			},
			[]string{
				"零新增硬编码规则！在合规授权训练集中按模板组补充该结构正样本 + 最小差异正常负样本（覆盖 raw/query/json 多视图）。",
				"执行模型离线重训或 Neyman-Pearson 偏置校准。",
			},
			[]string{"严格在零模板重叠 Holdout 与 `D2b_HardNeg` 上运行回归门禁，确认 `LostHits == 0 && NewFP == 0`。"},
		), traces
	}

	// ==================== FALSE POSITIVE (FP) ROOT-CAUSE ATTRIBUTION ====================
	// 1) Did B1 pure-filename decollision already fix this FP (e.g. `image_001.png`)?
	if strings.HasPrefix(mc.FirstResolvingTier, "B1_") {
		mech := "lexical_filename_or_token_collision"
		div := markDivergence(
			1, StageS1LexicalAtoms, RCLexicalAtomGap, mech,
			"纯文件名/短词元在旧字节特征中与命令词元发生碰撞，通过 S1 词法结构纯净度判定即可消解。",
			"Layer 1 Lexical Atom Morphology",
			[]string{"morpheme_sidecar.go", "payload_embed.go"},
		)
		return buildFPRecommendation(Step2ExtendMorphemeReduction, RCLexicalAtomGap, mech, div,
			"词法形态消歧不足（S1 纯文件名/标识符碰撞）：零操作符、零空白的纯净文件名触发了旧子串/N-gram 碰撞。",
			[]string{fmt.Sprintf("基线误报 Family=%s (Risk=%.3f)，S1 语素序列仅为纯净 `ident.ext` 结构。", base.Family, base.Risk)},
			[]string{"利用基础语素结构形态约束抑制无操作符/无逃逸的纯标量文件名误报。"},
			[]string{"同时使用 `image_001.png;id` 与 `../image_001.png` 反夹带正样本验证不被误豁免。"},
		), traces
	}

	// 2) Did the benign sample trigger false breakout / anomalous boundary in S2/S3/S4?
	if hasBreakout || hasAnomBound {
		stageIdx := 3
		stageID := StageS3CompositeReduction
		cat := RCStructuralReductionError
		mech := "benign_dsl_or_regex_pseudo_breakout"
		files := []string{"morpheme/reducers.go", "morpheme/scanner.go"}
		if !hasBreakout && hasAnomBound {
			stageIdx = 2
			stageID = StageS2BoundaryEvidence
			cat = RCLexicalAtomGap
			mech = "benign_punctuation_or_escape_boundary_collision"
			files = []string{"morpheme/boundaries.go", "morpheme/scanner.go"}
		}
		div := markDivergence(
			stageIdx, stageID, cat, mech,
			fmt.Sprintf("正常样本在语素扫描中激活了伪破闭合或异常边界信号 (breakout=%v, anom_bound=%v)，需先消解闭合配平再谈训练。",
				hasBreakout, hasAnomBound),
			"Layer 2/3/4 Quote/Regex/DSL Balanced Closure Disambiguation",
			files,
		)
		return buildFPRecommendation(Step2ExtendMorphemeReduction, cat, mech, div,
			fmt.Sprintf("%s：正常业务表达式/正则/标点在语素层触发了伪破闭合或异常边界信号，严禁此时强标 HardNegative 重训！", cat.CNLabel()),
			[]string{fmt.Sprintf("当前语素层激活了 breakout=%v, anom_bound=%v，与真实注入共享底层异常特征。", hasBreakout, hasAnomBound)},
			[]string{"检查 `atoms` 与 `composites` 中哪个符号（如正则 `^...$`、表格竖线 `a|b`、撇号）被误判为未闭合逃逸，完善闭合配平识别。"},
			[]string{"确认异常特征归零且与同外壳夹带注入的 `Semantic128` 相似度降至 < 0.90 后，再进入模型重训。"},
		), traces
	}

	// 3) Clean closed structure in S3/S4 (0 breakouts, 0 anomalous boundaries!), check S5 PVec2x Suppressor Failure vs S6 Model Bias vs S7 Rule Override!
	if mc.PVec2xPrimitivePeak >= 0.30 && mc.PVec2xSuppressorPeak < 0.35 && (contrast != nil && !contrast.SeparableInPVec2x && contrast.SeparableInSemantic128) {
		mech := "benign_keyword_mirror_suppressor_miss"
		div := markDivergence(
			5, StageS5FeatureProjection, RCFeatureProjectionLoss, mech,
			fmt.Sprintf("S3/S4 证明结构完整闭合且零逃逸，Semantic128 已可分 (cos=%.3f)，但旧 PVec2x 命中字面攻击原语 (peak=%.2f) 且正常抑制器未激活 (supp=%.2f)。",
				contrast.Semantic128CosineSim, mc.PVec2xPrimitivePeak, mc.PVec2xSuppressorPeak),
			"Stage 5 Feature Projection & White-Box Benign Anchor / Sidecar Fusion",
			[]string{"payload_embed.go", "morpheme/vector.go"},
		)
		return buildFPRecommendation(Step2ExtendMorphemeReduction, RCFeatureProjectionLoss, mech, div,
			"特征投影损失（S5 字面原语镜像碰撞且 PVec2x 抑制锚点未激活，而 Semantic128 已凭闭合性成功区分）：融合 Semantic128 闭合度特征或完善配平抑制锚点即可消除误报。",
			[]string{
				fmt.Sprintf("PVec2x 余弦相似度高达 %.3f（原语碰撞），而 Semantic128 余弦相似度已降至 %.3f（零破闭合残片）。", contrast.LegacyPVec2xCosineSim, contrast.Semantic128CosineSim),
			},
			[]string{"引入 `Semantic128` 的 `comp_complete_ratio` / 零 `frag_left_open_breakout` 侧车特征，或在 `payload_embed.go` 补齐该闭合体裁的白盒锚点。"},
			[]string{"成对回归测试该正常样本与同外壳夹带未闭合引号/子命令的对抗正样本（Anti-Smuggling Lock）。"},
		), traces
	}

	if !base.ModelIsAttack && base.Alert {
		mech := "hard_rule_override_on_benign_model_verdict"
		div := markDivergence(
			7, StageS7DecisionPolicy, RCModelClassificationBias, mech,
			fmt.Sprintf("统计分类模型已判为正常 (%s, conf=%.3f)，但 S7 硬规则/证据合成层强制覆盖为 Alert=true (Source=%s, Family=%s)。",
				base.PredictedClass, base.Confidence, base.Source, base.Family),
			"Stage 7 Post-Model Rule / Evidence Promotion Gate",
			[]string{"payload_result.go", "compiled_rules.go"},
		)
		return buildFPRecommendation(Step3CalibrateOrTrainModel, RCModelClassificationBias, mech, div,
			"裁决策略覆盖误报（S7 模型已判为正常，但后置规则/证据合成层强制拉起告警）：需收紧该后置规则的闭合结构前置条件。",
			[]string{fmt.Sprintf("模型预测 Class=%s (IsAttack=false)，告警来自 Source=%s (Family=%s)。", base.PredictedClass, base.Source, base.Family)},
			[]string{"检查 `minirehs_syntax.dominant_chain` 与 `Source`，要求该规则晋升 Alert 时必须伴随破闭合或非围栏上下文证据。"},
			[]string{"回放既有正样本回归集确认 `LostHits == 0`。"},
		), traces
	}

	mech := "benign_keyword_mirror_collision"
	div := markDivergence(
		6, StageS6ModelClassification, RCModelClassificationBias, mech,
		fmt.Sprintf("语素层证明零破闭合残片、零混淆边界 (complete_ratio=%.2f, prose=%.2f, config=%.2f, fence=%v)，分类器因字面词频偏差误判为 %s。",
			semVec[46], semVec[74], semVec[73], inFence, base.PredictedClass),
		"Stage 6 Authorized Hard-Negative Contrastive Retraining",
		[]string{"corpus.go", "trainer.go"},
	)
	return buildFPRecommendation(Step3CalibrateOrTrainModel, RCModelClassificationBias, mech, div,
		"模型分类偏差（S6 语素特征已证明结构闭合/正常文档或配置语境，分类器因共享关键字误判）：通过成对补充 HardNegative + 反夹带正样本重训解决！",
		[]string{
			fmt.Sprintf("旧基线触发误报 (Family=%s, Class=%s, Risk=%.3f)。", base.Family, base.PredictedClass, base.Risk),
			fmt.Sprintf("语素 X 光确认：零破闭合残片、零混淆控制边界 (complete_ratio=%.2f, prose_doc=%.2f, config=%.2f)。", semVec[46], semVec[74], semVec[73]),
		},
		[]string{
			"将该类正常业务模板作为 `IsHardNegative=true` 加入合规授权训练集。",
			"同步配对至少 50% 比例的『同外壳注入真实未闭合逃逸/子命令』对比正样本，防止学出免检白名单外壳。",
		},
		[]string{"重训后同时检查 Holdout `HardNegFPR == 0%` 与反夹带正样本 `100%` 检出。"},
	), traces
}

func buildFNRecommendation(step TriageStep, cat RootCauseCategory, mech string, div DivergencePoint, summary string, causes, actions, verify []string) TriageRecommendation {
	return TriageRecommendation{
		OutcomeType:        "FN",
		Step:               step,
		Category:           cat,
		CategoryCN:         cat.CNLabel(),
		MechanismTag:       mech,
		EarliestDivergence: div,
		Summary:            summary,
		RootCauses:         causes,
		NextActions:        actions,
		VerificationSteps:  verify,
		Guardrails: []string{
			"严禁使用 evaluation_only / training_eligible=false 评估语料参与训练或调阈值！",
			"严禁通过添加单样本硬编码字符串或降低全局阈值来刷召回率。",
		},
	}
}

func buildFPRecommendation(step TriageStep, cat RootCauseCategory, mech string, div DivergencePoint, summary string, causes, actions, verify []string) TriageRecommendation {
	return TriageRecommendation{
		OutcomeType:        "FP",
		Step:               step,
		Category:           cat,
		CategoryCN:         cat.CNLabel(),
		MechanismTag:       mech,
		EarliestDivergence: div,
		Summary:            summary,
		RootCauses:         causes,
		NextActions:        actions,
		VerificationSteps:  verify,
		Guardrails: []string{
			"Feature-Label Hygiene 铁律：特征尚未区分前严禁强塞 HardNegative 重训；每补正常模板必须配对反夹带对抗正样本。",
		},
	}
}

func inferStructuralMechanism(semVec morpheme.Semantic128, hasBreakout, hasTautology, hasExec bool) string {
	switch {
	case hasTautology && hasBreakout:
		return "unclosed_breakout_tautology"
	case semVec[morpheme.DimFragDetachedAttribute] > 0 || semVec[morpheme.DimCompElementStart] > 0:
		return "detached_attr_or_tag_event"
	case semVec[morpheme.DimCompPipelineChain] > 0:
		return "shell_wrapper_pipeline_or_subshell"
	case semVec[morpheme.DimCompSubshellTemplate] > 0:
		return "template_delim_expression"
	case semVec[morpheme.DimCompFunctionCall] > 0:
		return "inline_call_or_interpreter_exec"
	case hasBreakout:
		return "partial_ast_delimiter_breakout"
	case hasExec:
		return "composite_exec_structure"
	default:
		return "high_salience_grammar_island"
	}
}

func buildInitialStageTraces(
	c CaseInput,
	base BaselineVerdict,
	msum MorphemeSummary,
	comp CompletenessProfile,
	mc ModelContributionSummary,
	contrast *ContrastDiagnosis,
	isContextAmbig bool,
) []StageTrace {
	s0Status := "OK"
	if isContextAmbig && msum.Mode != "http" {
		s0Status = "CONTEXT_AMBIGUOUS"
	}
	s0Summary := fmt.Sprintf("mode=%s, len=%dB, derived_changed=%v", msum.Mode, len(c.Input), msum.DerivedChanged)
	if msum.Mode == "http" {
		s0Summary = fmt.Sprintf("mode=http (%s %s), dissected_fields=%d, cross_field_leak=%v",
			base.HTTPMethod, base.HTTPPath, base.HTTPFields, comp.CrossFieldLeakage)
	}

	s1Status := "OK"
	if comp.HasResourceOverflow || comp.IsTruncated {
		s1Status = "DEGRADED"
	}

	cosNote := "no_contrast"
	if contrast != nil {
		cosNote = fmt.Sprintf("cos(Sem128)=%.4f, cos(PVec2x)=%.4f, separable=%v",
			contrast.Semantic128CosineSim, contrast.LegacyPVec2xCosineSim, contrast.SeparableInSemantic128)
	}

	return []StageTrace{
		{
			Index:   0,
			Stage:   StageS0FramingContext,
			Status:  s0Status,
			Summary: s0Summary,
		},
		{
			Index:   1,
			Stage:   StageS1LexicalAtoms,
			Status:  s1Status,
			Summary: fmt.Sprintf("atoms=%d, ribbon=%s", msum.AtomsEmitted, truncateStr(msum.AtomRibbon, 72)),
		},
		{
			Index:   2,
			Stage:   StageS2BoundaryEvidence,
			Status:  "OK",
			Summary: fmt.Sprintf("boundaries=%d, notable=%d, discontinuity=%v", msum.BoundariesEmitted, len(msum.NotableBoundaries), comp.HasDiscontinuity),
		},
		{
			Index:   3,
			Stage:   StageS3CompositeReduction,
			Status:  "OK",
			Summary: fmt.Sprintf("composites=%d, dominant_lang=%s (ambiguity=%.2f)", msum.CompositesReduced, msum.DominantLanguage, msum.LanguageAmbiguity),
		},
		{
			Index:   4,
			Stage:   StageS4PartialASTSemantics,
			Status:  "OK",
			Summary: fmt.Sprintf("islands=%d, relations=%d, fragments=%v, minirehs_chain=%s", msum.IslandsFormed, msum.RelationsProven, msum.ActiveFragments, nonEmpty(msum.MinirehsSyntax.DominantChain, "-")),
		},
		{
			Index:   5,
			Stage:   StageS5FeatureProjection,
			Status:  "OK",
			Summary: fmt.Sprintf("prim_peak=%.2f, supp_peak=%.2f, conflict=%v | %s", mc.PVec2xPrimitivePeak, mc.PVec2xSuppressorPeak, mc.SuppressorConflict, cosNote),
		},
		{
			Index:   6,
			Stage:   StageS6ModelClassification,
			Status:  "OK",
			Summary: fmt.Sprintf("B0_pred=%s (atk=%v, prob=%.3f, tier=%s) | Sidecar_pred=%s (prob=%.3f)", mc.BaselineTopClass, mc.BaselineIsAttack, mc.BaselineAttackProb, mc.BaselineTier, nonEmpty(mc.SidecarTopClass, "-"), mc.SidecarAttackProb),
		},
		{
			Index:   7,
			Stage:   StageS7DecisionPolicy,
			Status:  "OK",
			Summary: fmt.Sprintf("B0_alert=%v, review=%v, risk=%.4f, family=%s, first_resolving_tier=%s", base.Alert, base.Review, base.Risk, nonEmpty(base.Family, "-"), nonEmpty(mc.FirstResolvingTier, "-")),
		},
	}
}

func resolveExpectedOutcome(expected string, alert bool) (expNorm, outcome string) {
	exp := strings.ToLower(strings.TrimSpace(expected))
	switch {
	case exp == "attack" || exp == "malicious" || exp == "1" || exp == "true" || strings.HasPrefix(exp, "malicious"):
		if alert {
			return "attack", "PASS"
		}
		return "attack", "FN"
	case exp == "benign" || exp == "normal" || exp == "clean" || exp == "0" || exp == "false" || strings.HasPrefix(exp, "benign"):
		if !alert {
			return "benign", "PASS"
		}
		return "benign", "FP"
	default:
		return "", "EXPLORATORY"
	}
}

func parseInputMode(s string) (morpheme.InputMode, string) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "query":
		return morpheme.ModeQuery, "query"
	case "form":
		return morpheme.ModeForm, "form"
	case "json":
		return morpheme.ModeJSON, "json"
	case "http":
		return morpheme.ModeHTTPField, "http"
	default:
		return morpheme.ModePayload, "payload"
	}
}

func isInherentContextAmbiguousInput(
	raw string,
	ws *morpheme.Workspace,
	hasBreakout, hasSmugglingBound, hasExecStructure, hasTautology bool,
) bool {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 96 {
		return false
	}
	if hasBreakout || hasSmugglingBound || hasExecStructure || hasTautology {
		return false
	}
	if strings.Contains(trimmed, "../") || strings.Contains(trimmed, `..\`) {
		return false
	}

	atoms := ws.EffectiveAtomsForCheck()
	if len(atoms) == 0 {
		return false
	}

	// 1. Single bare identifier/keyword/number token ("id", "whoami", "select", "like")
	if len(atoms) == 1 && (atoms[0].IsIdentifierLike() || atoms[0].IsNumeric()) {
		return true
	}

	// 2. Clean path / package.Class / filename / host:port without spaces, quotes, or shell/HTML metacharacters
	if !strings.ContainsAny(trimmed, " \t\r\n'\"`;|&$<>(){}") {
		allPathOrHostAtoms := true
		for _, a := range atoms {
			if a.IsIdentifierLike() || a.IsNumeric() || a.Op == morpheme.OpDot || a.Op == morpheme.OpDiv ||
				a.Op == morpheme.OpSub || a.Op == morpheme.OpColonKV || a.Kind == morpheme.AtomEscape {
				continue
			}
			allPathOrHostAtoms = false
			break
		}
		if allPathOrHostAtoms {
			return true
		}
	}
	return false
}

func buildMorphemeSummary(
	ws *morpheme.Workspace,
	vec morpheme.Semantic128,
	pvec secvec.PVec2x,
	minirehsSyn MinirehsSyntaxSummary,
	raw []byte,
	mode string,
) MorphemeSummary {
	atoms := ws.EffectiveAtomsForCheck()
	bounds := ws.PrimaryBoundaries()
	if ws.DerivedChanged() {
		bounds = ws.DerivedBoundaries()
	}
	comps := ws.EffectiveComposites()
	islands := ws.EffectiveIslands()
	langs := ws.EffectiveLanguages()

	atomDumps := make([]AtomDump, 0, minInt(len(atoms), 32))
	for i := 0; i < len(atoms) && i < 32; i++ {
		a := atoms[i]
		atomDumps = append(atomDumps, AtomDump{
			Index:     i,
			Kind:      atomKindName(a.Kind),
			Family:    atomFamilyName(a.Kind.Family()),
			RawSpan:   [2]int{int(a.RawStart), int(a.RawEnd)},
			Excerpt:   safeExcerpt(raw, int(a.RawStart), int(a.RawEnd), 40),
			Decoded:   a.Flags&morpheme.AtomFlagFromDecoded != 0,
			Fullwidth: a.Flags&morpheme.AtomFlagFullwidthFolded != 0,
			MixedScrp: a.Flags&morpheme.AtomFlagMixedScriptToken != 0,
			CJKProse:  a.Flags&morpheme.AtomFlagCJKOrIntlWord != 0,
			UnclosedQ: a.Flags&morpheme.AtomFlagUnclosedQuote != 0,
			Repeated:  a.Flags&morpheme.AtomFlagRepeatedLocalSym != 0,
			ExactByte: a.Flags&morpheme.AtomFlagExactByteVerified != 0,
		})
	}

	var bndDumps []BoundaryDump
	for i := 0; i < len(bounds) && len(bndDumps) < 24; i++ {
		b := bounds[i]
		notable := b.Flags&(morpheme.BoundFlagLowersConfidence|morpheme.BoundFlagDecoded|morpheme.BoundFlagHardBarrier) != 0 ||
			b.KindMask&(morpheme.BoundCommentCandidate|morpheme.BoundNumIdent|morpheme.BoundControlChar|morpheme.BoundUnicodeSeparator|morpheme.BoundDecodeLayerDelta|morpheme.BoundHTTPField|morpheme.BoundDocRegion) != 0
		if !notable {
			continue
		}
		bndDumps = append(bndDumps, BoundaryDump{
			Index:       i,
			RawSpan:     [2]int{int(b.RawStart), int(b.RawEnd)},
			Strength:    boundaryStrengthName(b.Strength),
			Kinds:       boundaryKindNames(b.EffectiveKindMask()),
			LowConf:     b.Flags&morpheme.BoundFlagLowersConfidence != 0,
			Decoded:     b.Flags&morpheme.BoundFlagDecoded != 0,
			HardBarrier: b.BlocksReduction(),
		})
	}

	compDumps := make([]CompositeDump, 0, minInt(len(comps), 24))
	for i := 0; i < len(comps) && i < 24; i++ {
		c := comps[i]
		compDumps = append(compDumps, CompositeDump{
			Kind:      compositeKindName(c.Kind),
			Fragment:  fragmentKindName(c.Frag),
			Truth:     truthName(c.Truth),
			ValRel:    valRelName(c.ValRel),
			RawSpan:   [2]int{int(c.RawStart), int(c.RawEnd)},
			Excerpt:   safeExcerpt(raw, int(c.RawStart), int(c.RawEnd), 48),
			Depth:     c.Depth,
			LowConf:   c.Flags&morpheme.CompFlagHasLowConfBound != 0,
			LeftOpen:  c.Flags&morpheme.CompFlagLeftExternalOpen != 0,
			RightOpen: c.Flags&morpheme.CompFlagRightExternalOpen != 0,
			InFence:   c.Flags&morpheme.CompFlagInsideDocFence != 0,
			Decoded:   c.Flags&morpheme.CompFlagFromDecodedView != 0,
		})
	}

	islDumps := make([]IslandDump, 0, len(islands))
	for _, isl := range islands {
		islDumps = append(islDumps, IslandDump{
			PrimaryComp: compositeKindName(isl.PrimaryComp),
			Fragments:   fragmentMaskNames(isl.FragMask),
			Truth:       truthName(isl.Truth),
			RawSpan:     [2]int{int(isl.RawStart), int(isl.RawEnd)},
			Excerpt:     safeExcerpt(raw, int(isl.RawStart), int(isl.RawEnd), 56),
			AtomCount:   isl.AtomCount,
			CompCount:   isl.CompCount,
			MaxDepth:    isl.MaxDepth,
			Salience:    isl.Salience,
		})
	}

	names := morpheme.FeatureNames128()
	var activeSem []FeatureActivation
	for i := 0; i < 80; i++ {
		if vec[i] >= 0.05 {
			activeSem = append(activeSem, FeatureActivation{
				Space: "Semantic128",
				Dim:   i,
				Name:  names[i],
				Value: vec[i],
			})
		}
	}
	sort.Slice(activeSem, func(i, j int) bool {
		return activeSem[i].Value > activeSem[j].Value
	})
	if len(activeSem) > 10 {
		activeSem = activeSem[:10]
	}

	pvecExps := pvec.ExplainWhiteBox(8)
	activePV := make([]FeatureActivation, 0, len(pvecExps))
	for _, ex := range pvecExps {
		activePV = append(activePV, FeatureActivation{
			Space: "PVec2x",
			Dim:   ex.Index,
			Name:  ex.Name,
			Value: ex.Value,
		})
	}

	return MorphemeSummary{
		Mode:              mode,
		DerivedChanged:    ws.DerivedChanged(),
		StatusIncomplete:  ws.Status.IsIncomplete(),
		HasOverflow:       ws.Status.HasOverflow(),
		BytesScanned:      ws.Ledger.BytesScanned,
		AtomsEmitted:      ws.Ledger.AtomsEmitted,
		BoundariesEmitted: ws.Ledger.BoundariesEmitted,
		CompositesReduced: ws.Ledger.CompositesReduced,
		IslandsFormed:     ws.Ledger.IslandsFormed,
		RelationsProven:   ws.Ledger.RelationsProven,
		DominantLanguage:  languageName(langs.Dominant),
		LanguageAmbiguity: langs.Ambiguity,
		LanguageConflict:  langs.Conflict,
		ActiveFragments:   fragmentMaskNames(ws.EffectiveFragments()),
		AtomRibbon:        formatAtomRibbon(atoms, raw, 12),
		Atoms:             atomDumps,
		NotableBoundaries: bndDumps,
		Composites:        compDumps,
		Islands:           islDumps,
		MinirehsSyntax:    minirehsSyn,
		TopSemanticCoords: activeSem,
		TopPVec2xCoords:   activePV,
	}
}
