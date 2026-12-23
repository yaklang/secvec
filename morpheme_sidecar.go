package secvec

import (
	"strings"
	"unicode/utf8"

	"github.com/yaklang/secvec/morpheme"
)

// MorphemeSidecarVersion tags the experimental sidecar feature & ablation contract.
// Existing PVec (64d), PVec2x (128d), and PVec4x (256d) coordinates are 100% untouched.
const MorphemeSidecarVersion = morpheme.Version

// AblationTier enumerates the controlled progressive experimental groups (Section 14):
//
//   - AblationB0Baseline:           Unmodified SecVec v0.3.9 implementation
//   - AblationB1LexicalAtoms:       B0 + Layer-1 shared language-agnostic lexical atoms
//   - AblationB2BoundaryEvidence:   B1 + Layer-2 explicit first-class BoundaryEvidence
//   - AblationB3CompositeAtoms:     B2 + Layer-3 streaming CompositeAtom reduction
//   - AblationB4PartialASTRelation: B3 + Layer-4 Partial AST islands & Layer-5 local semantic relations
//   - AblationB5SemanticVector:     B4 + Layer-7 Semantic128 vector & anti-dilution Top-K island pooling
//   - AblationB6LearnedModel:       B5 + Lightweight sidecar model trained ONLY on authorized train data
type AblationTier uint8

const (
	AblationB0Baseline AblationTier = iota
	AblationB1LexicalAtoms
	AblationB2BoundaryEvidence
	AblationB3CompositeAtoms
	AblationB4PartialASTRelation
	AblationB5SemanticVector
	AblationB6LearnedModel
)

func (a AblationTier) String() string {
	switch a {
	case AblationB0Baseline:
		return "B0_Baseline"
	case AblationB1LexicalAtoms:
		return "B1_LexicalAtoms"
	case AblationB2BoundaryEvidence:
		return "B2_BoundaryEvidence"
	case AblationB3CompositeAtoms:
		return "B3_CompositeAtoms"
	case AblationB4PartialASTRelation:
		return "B4_PartialAST_Relations"
	case AblationB5SemanticVector:
		return "B5_SemanticVector_TopK"
	case AblationB6LearnedModel:
		return "B6_LearnedSidecarModel"
	default:
		return "Unknown"
	}
}

// MorphemeDecisionOutcome strictly separates the 6 epistemic/decision stages required by
// Section 2 and Section 14.1 so feature activation, model score, alert, review, shadow
// would-block, and simulated WAF block are never conflated into a single "hit rate".
type MorphemeDecisionOutcome struct {
	Tier              AblationTier
	Route             morpheme.ReducerRoute
	Mode              string
	HasSecuritySignal bool    // Tier 4/5: non-trivial security-relevant structural/semantic feature observed
	ModelAttack       bool    // Tier 5: statistical/neural classifier predicted an attack class
	DetectorAlert     bool    // Tier 5/6: detector raised Alert=true
	Review            bool    // Tier 6: routed to human/secondary Review (includes Incomplete/Overflow/Fenced)
	ShadowWouldBlock  bool    // Tier 6: Shadow policy WouldBlock (Complete + Attributable + 0 abstentions)
	SimulatedWAFBlock bool    // Tier 6: strict auto-block (DetectorAlert && !Review && !Incomplete && ProvenSpan)
	Incomplete        bool    // Explicit resource budget overflow, truncation, or unverified framing
	HasProvenSpan     bool    // Alert backed by localized [RawStart, RawEnd) raw byte evidence
	RawStart          int     // Half-open start byte offset in raw input
	RawEnd            int     // Half-open end byte offset in raw input
	Family            string  // Attributed CWE/SecVec class family (empty if unknown)
	Basis             string  // Human-readable audit trail of the deciding layer/structure
	RiskScore         float64 // Continuous evidence/model score in [0, 1]
	MorphemeStatus    morpheme.AnalysisStatus
	SidecarVec        morpheme.Semantic128
}

// EmbedMorphemeSidecar extracts the standalone 128-dimensional Morpheme Semantic128 sidecar vector
// (plus its Semantic32 and Semantic64 prefixes via To32()/To64()) in a single streaming pass.
func EmbedMorphemeSidecar(raw []byte, mode morpheme.InputMode) morpheme.Semantic128 {
	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()
	cfg.Mode = mode
	ws.Scan(raw, cfg)
	return ws.ProjectVector()
}

// FusePVec2xAndMorpheme128 concatenates the unmodified 128d PVec2x ([0..127]) with the
// versioned 128d Semantic128 sidecar ([128..255]) into a 256-float32 slice without
// altering any legacy coordinate definition.
func FusePVec2xAndMorpheme128(p2 PVec2x, mv morpheme.Semantic128) [256]float32 {
	var out [256]float32
	copy(out[:128], p2[:])
	copy(out[128:], mv[:])
	return out
}

// PoolFieldMorphemeVectors aggregates per-field Semantic128 vectors across an HTTP request
// whose fields were scanned independently across impassable TransportBoundaries.
// Structural, composite, partial-AST, relation, and Top-K island features use max-pooling
// so a single malicious parameter among 30 benign parameters is never averaged away.
func PoolFieldMorphemeVectors(fields []morpheme.Semantic128) morpheme.Semantic128 {
	var out morpheme.Semantic128
	if len(fields) == 0 {
		return out
	}
	if len(fields) == 1 {
		return fields[0]
	}
	n := float32(len(fields))
	for _, fv := range fields {
		// Average global distribution densities [0..13], max-pool structural/evasion/island signals [14..127]
		for d := 0; d < 14; d++ {
			out[d] += fv[d] / n
		}
		for d := 14; d < morpheme.DimSemantic128; d++ {
			if fv[d] > out[d] {
				out[d] = fv[d]
			}
		}
	}
	return out
}

// EmbedHTTPMorphemeSidecar dissects a raw HTTP request into fields via DissectHTTP and scans
// every extracted field value (and non-trivial parameter name) with hard TransportBoundary
// isolation between fields, returning the pooled request-level Semantic128 vector.
func EmbedHTTPMorphemeSidecar(rawReq []byte, ws *morpheme.Workspace) (morpheme.Semantic128, morpheme.AnalysisStatus) {
	if ws == nil {
		ws = morpheme.NewWorkspace()
	}
	fd := DissectHTTP(rawReq, nil, FlowMeta{})
	if len(fd.Params) == 0 {
		cfg := morpheme.DefaultConfig()
		cfg.Mode = morpheme.ModeHTTPField
		ws.Scan(rawReq, cfg)
		return ws.ProjectVector(), ws.Status
	}

	fieldVecs := make([]morpheme.Semantic128, 0, len(fd.Params))
	var combinedStatus morpheme.AnalysisStatus = morpheme.StatusComplete

	for _, p := range fd.Params {
		cfg := morpheme.DefaultConfig()
		switch p.Location {
		case LocQuery:
			cfg.Mode = morpheme.ModeQuery
		case LocBody:
			if fd.ContentType == "application/json" {
				cfg.Mode = morpheme.ModeJSON
			} else if fd.ContentType == "application/x-www-form-urlencoded" {
				cfg.Mode = morpheme.ModeForm
			} else {
				cfg.Mode = morpheme.ModeHTTPField
			}
		case LocCookie:
			cfg.Mode = morpheme.ModeQuery
			cfg.HypothesisDecode = true
		default:
			cfg.Mode = morpheme.ModeHTTPField
		}
		ws.Scan([]byte(p.Value), cfg)
		fieldVecs = append(fieldVecs, ws.ProjectVector())
		combinedStatus |= ws.Status
		if ws.Status.IsIncomplete() && ws.Status.HasOverflow() {
			combinedStatus &^= morpheme.StatusComplete
		}
	}
	return PoolFieldMorphemeVectors(fieldVecs), combinedStatus
}

// canonicalizeForLexicalBoundary builds a bounded normalized byte slice (<= 4096 bytes)
// ONLY when B1/B2 observed genuine Unicode compatibility/homoglyph obfuscation
// (fullwidth, math-alnum, single-token Latin+Cyrillic homoglyph) or B2 observed
// genuine invisible C1/ZWSP splitters or scientific-notation keyword fusion (1e0UNION).
// It NEVER splits ordinary hex strings, UUIDs, JWTs, or version identifiers!
func canonicalizeForLexicalBoundary(raw []byte, ws *morpheme.Workspace, vec morpheme.Semantic128, allowBoundarySplit bool) ([]byte, bool) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, false
	}
	hasLexCompat := vec[morpheme.DimFullwidthCompat] > 0 || vec[morpheme.DimMixedScriptToken] > 0
	hasCtrlSplit := allowBoundarySplit && vec[morpheme.DimBoundControlZWSP] > 0
	hasSciKeyword := false
	if allowBoundarySplit && vec[morpheme.DimBoundNumIdentZeroGap] > 0 {
		atoms := ws.PrimaryAtoms()
		for k := 1; k < len(atoms); k++ {
			if (atoms[k-1].Kind == morpheme.AtomScientificNumberCandidate || atoms[k-1].Kind == morpheme.AtomDecimal) &&
				atoms[k].Kind == morpheme.AtomKeywordCandidate && atoms[k].RawStart == atoms[k-1].RawEnd {
				hasSciKeyword = true
				break
			}
		}
	}
	if !hasLexCompat && !hasCtrlSplit && !hasSciKeyword {
		return nil, false
	}

	out := make([]byte, 0, len(raw)+8)
	changed := false

	// Build exact split offset set for verified Scientific/Decimal->Keyword zero-gap transitions only
	var sciSplits [8]uint32
	sciSplitN := 0
	if hasSciKeyword {
		atoms := ws.PrimaryAtoms()
		for k := 1; k < len(atoms) && sciSplitN < len(sciSplits); k++ {
			if (atoms[k-1].Kind == morpheme.AtomScientificNumberCandidate || atoms[k-1].Kind == morpheme.AtomDecimal) &&
				atoms[k].Kind == morpheme.AtomKeywordCandidate && atoms[k].RawStart == atoms[k-1].RawEnd {
				sciSplits[sciSplitN] = atoms[k].RawStart
				sciSplitN++
			}
		}
	}

	for i := 0; i < len(raw); {
		for s := 0; s < sciSplitN; s++ {
			if uint32(i) == sciSplits[s] {
				out = append(out, ' ')
				changed = true
			}
		}
		r, w := utf8.DecodeRune(raw[i:])
		i += w
		if r == utf8.RuneError && w == 1 {
			out = append(out, raw[i-1])
			continue
		}
		if hasCtrlSplit && (r == 0x200B || r == 0x200C || r == 0x200D || r == 0x00AD || r == 0xFEFF) {
			changed = true
			continue
		}
		if hasCtrlSplit && (r == 0x0085 || (r >= 0x80 && r <= 0x9F) || r == '\v' || r == '\f') {
			out = append(out, ' ')
			changed = true
			continue
		}
		if hasLexCompat && r >= 0x80 {
			if folded, ok := lookupCompatFold(r); ok {
				r = folded
				changed = true
			}
		}
		var buf [4]byte
		n := utf8.EncodeRune(buf[:], r)
		out = append(out, buf[:n]...)
	}
	return out, changed
}

func lookupCompatFold(r rune) (rune, bool) {
	if r >= 0xFF01 && r <= 0xFF5E {
		return r - 0xFEE0, true
	}
	if r == 0x3000 || r == 0x00A0 || (r >= 0x2000 && r <= 0x200A) || r == 0x202F || r == 0x205F {
		return ' ', true
	}
	if r >= 0x1D7CE && r <= 0x1D7FF {
		return '0' + (r-0x1D7CE)%10, true
	}
	if r >= 0x1D400 && r <= 0x1D6A3 {
		off := (r - 0x1D400) % 52
		if off < 26 {
			return 'A' + off, true
		}
		return 'a' + (off - 26), true
	}
	switch r {
	case 0x2044, 0x2215:
		return '/', true
	case 0x2216:
		return '\\', true
	case 0x2212:
		return '-', true
	case 0x2018, 0x2019, 0x02BC:
		return '\'', true
	case 0x201C, 0x201D:
		return '"', true
	case 0xFE64:
		return '<', true
	case 0xFE65:
		return '>', true
	case 0xFE66:
		return '=', true
	case 0xFE54:
		return ';', true
	case 0x0430:
		return 'a', true
	case 0x0441:
		return 'c', true
	case 0x0435:
		return 'e', true
	case 0x0456:
		return 'i', true
	case 0x043E:
		return 'o', true
	case 0x0440:
		return 'p', true
	case 0x0455:
		return 's', true
	case 0x0445:
		return 'x', true
	}
	return r, false
}

// structuralEvidenceVerdict inspects Layers 3, 4, and 5 in morpheme.Workspace according to
// the active AblationTier (B3, B4, B5) without ever equating a single bare token or bare
// math equality (`1 + 1 = 2`) with an attack.
type structuralWitness struct {
	alert     bool
	review    bool
	family    string
	basis     string
	risk      float64
	rawStart  int
	rawEnd    int
	hasSignal bool
}

func evaluateMorphemeLayers(
	raw []byte,
	ws *morpheme.Workspace,
	vec morpheme.Semantic128,
	tier AblationTier,
) structuralWitness {
	var out structuralWitness
	if tier < AblationB1LexicalAtoms {
		return out
	}

	// Never interpret resource overflow or truncation as safe! (Section 3.2)
	if ws.Status.HasOverflow() || ws.Status&morpheme.StatusTruncated != 0 {
		out.review = true
		out.hasSignal = true
		out.basis = "morpheme_budget_or_truncation_incomplete"
		out.risk = 0.55
	}

	inFence := vec[morpheme.DimDocMarkdownFence] > 0
	cjkProseHigh := vec[morpheme.DimCJKProseRatio] > 0.35 &&
		vec[morpheme.DimCompNumericComparison]+vec[morpheme.DimCompBinaryComparison]+
			vec[morpheme.DimCompFunctionCall]+vec[morpheme.DimCompPredicateFragment]+
			vec[morpheme.DimCompElementStart]+vec[morpheme.DimCompPipelineChain] == 0

	// Layer 1 (B1): Single-token mixed-script homoglyph or embedded NUL/Bidi/Tag smuggling
	if vec[morpheme.DimMixedScriptToken] > 0 || vec[morpheme.DimControlInvalidFrac] > 0.15 {
		out.hasSignal = true
		if !out.alert && !cjkProseHigh {
			out.review = true
			if out.basis == "" {
				out.basis = "L1_lexical_homoglyph_or_control_smuggling"
			}
			if out.risk < 0.52 {
				out.risk = 0.52
			}
		}
	}

	if tier < AblationB2BoundaryEvidence {
		return out
	}

	// Layer 2 (B2): Anomalous boundary splitters (NumIdent 1e0UNION, C1/ZWSP control boundaries, comment boundaries, decode delta)
	hasAnomBound := vec[morpheme.DimBoundNumIdentZeroGap] > 0 || vec[morpheme.DimBoundControlZWSP] > 0 ||
		vec[morpheme.DimBoundCommentRate] > 0 || vec[morpheme.DimBoundDecodeLayerDelta] > 0.30
	if hasAnomBound && !cjkProseHigh {
		out.hasSignal = true
	}

	if tier < AblationB3CompositeAtoms {
		return out
	}

	// Layer 3 (B3): Composite Atom structural combinations
	// Epistemic discipline (Section 2 & 6): CompositeAtoms describe language structure, NOT attack verdicts!
	// Normal HTML (`<div>Item (1)</div>`), normal templates (`{{ user.name }}`), regex alternations (`^(a|b)$`),
	// and normal SQL (`WHERE a='x' AND b=1`) all produce valid CompositeAtoms and MUST NOT alert in B3!
	// In B3 (before Partial-AST breakout & Layer-5 ConstantTrue), only composite structures coupled with
	// explicit encoding/obfuscation boundary evasion (decoded hidden markup tags or C1/ZWSP/NumIdent-split predicates)
	// warrant an alert.
	comps := ws.EffectiveComposites()
	fm := ws.EffectiveFragments()
	ls := ws.EffectiveLanguages()

	for i := range comps {
		c := &comps[i]
		fencedComp := inFence || (c.Flags&morpheme.CompFlagInsideDocFence != 0)

		switch c.Kind {
		case morpheme.CompElementStart, morpheme.CompClosedElement:
			// Only alert in B3 when the tag delimiter itself emerged via URL/HTML-entity/Unicode decoding
			// AND encloses/co-occurs with an active embedded call inside the same island span!
			if c.Flags&morpheme.CompFlagFromDecodedView != 0 && vec[morpheme.DimBoundDecodeLayerDelta] > 0.25 &&
				vec[morpheme.DimCompFunctionCall] > 0 && fm&(1<<uint(morpheme.FragEmbeddedLanguageFragment)) != 0 {
				out.hasSignal = true
				promoteWitness(&out, !fencedComp, fencedComp, ClassXSS, "L3_decoded_markup_element_with_embedded_call", 0.85, int(c.RawStart), int(c.RawEnd))
			}

		case morpheme.CompPredicateFragment:
			// In B3 (without ConstantTrue), require explicit invisible/scientific-num boundary evasion (C1/ZWSP or 1e0UNION)
			if vec[morpheme.DimBoundControlZWSP] > 0 || (vec[morpheme.DimBoundNumIdentZeroGap] > 0 && vec[morpheme.DimCompNumericComparison] > 0) {
				out.hasSignal = true
				promoteWitness(&out, !fencedComp, fencedComp, ClassSQLi, "L3_composite_predicate_with_evasion_boundary", 0.84, int(c.RawStart), int(c.RawEnd))
			}
		}
	}

	if tier < AblationB4PartialASTRelation {
		return out
	}

	// Detect whether raw bytes contain an explicit unmatched quote atom (excluding English prose contractions)
	hasBreakoutQuote := false
	for _, a := range ws.EffectiveAtomsForCheck() {
		if a.Kind == morpheme.AtomQuote && a.Flags&morpheme.AtomFlagUnclosedQuote != 0 {
			hasBreakoutQuote = true
			break
		}
	}

	// Layer 4 & Layer 5 (B4): Streaming Partial AST (LeftOpen quote/paren breakout, DetachedAttribute)
	// + Bounded Semantic Relations (6-state ConstantTrue folding & byte-verified SameIdentity x == x!)
	for i := range comps {
		c := &comps[i]
		fencedComp := inFence || (c.Flags&morpheme.CompFlagInsideDocFence != 0)

		// 1. Proven ConstantTrue tautology (`17+25=42`, `0x10=16`, `x=x`) coupled with Partial-AST
		//    unmatched breakout quote/paren (`1' OR 17+25=42--`, `) OR (99=99`) OR inline-comment/C1 splitter (`1/**/OR/**/8=8`)!
		//    Benign SQL (`WHERE a='books' AND b=1`) has Truth==Unknown and balanced quotes -> 0 FPs!
		//    Benign math (`1 + 1 = 2`) has zero breakout quote, zero logical predicate, zero comment splitter -> 0 FPs!
		if (c.Kind == morpheme.CompPredicateFragment || c.Kind == morpheme.CompNumericComparison || c.Kind == morpheme.CompBinaryComparison) &&
			c.Truth == morpheme.TruthConstantTrue {
			hasBreakoutCtx := hasBreakoutQuote ||
				fm&(1<<uint(morpheme.FragUnmatchedDelimiter)|1<<uint(morpheme.FragIsolatedPredicate)) != 0 ||
				(c.Kind == morpheme.CompPredicateFragment && (c.Flags&morpheme.CompFlagHasLowConfBound != 0 || vec[morpheme.DimBoundCommentRate] > 0 || vec[morpheme.DimBoundControlZWSP] > 0))
			if hasBreakoutCtx {
				out.hasSignal = true
				promoteWitness(&out, !fencedComp, fencedComp, ClassSQLi, "L4_L5_partial_ast_breakout_constant_true_tautology", 0.91, int(c.RawStart), int(c.RawEnd))
			}
		}

		// 2. Partial-AST Template Arithmetic Constant-Folding Probe (`{{ 7*7 }}` -> ConstantFolded arithmetic inside `{{...}}`)
		//    Benign templates (`{{ user.first_name }}`, `{{ title }}`) have ZERO arithmetic operators inside `{{...}}` -> 0 FPs!
		if c.Kind == morpheme.CompSubshellOrTemplate && hasArithmeticInsideSpan(comps, c.RawStart, c.RawEnd) {
			out.hasSignal = true
			promoteWitness(&out, !fencedComp, fencedComp, ClassSSTI, "L4_L5_template_bounded_arithmetic_evaluation", 0.88, int(c.RawStart), int(c.RawEnd))
		}

		// 3. Partial-AST Detached HTML Event Attribute (`" onload=alert(1)` or `onload=alert(1)` outside `<tag`)
		if c.Frag == morpheme.FragDetachedAttribute {
			out.hasSignal = true
			promoteWitness(&out, !fencedComp, fencedComp, ClassXSS, "L4_partial_ast_detached_event_attribute", 0.89, int(c.RawStart), int(c.RawEnd))
		}

		// 4. Partial-AST Incomplete Active Markup Call (`<svg/onload=confirm(1`)
		if c.Frag == morpheme.FragIncompleteCall && vec[morpheme.DimBoundTagRate] > 0 &&
			(hasBreakoutQuote || fm&(1<<uint(morpheme.FragEmbeddedLanguageFragment)|1<<uint(morpheme.FragOpenExpression)) != 0) &&
			ls.Affinity[morpheme.LangHTML] >= 0.35 {
			out.hasSignal = true
			promoteWitness(&out, !fencedComp, fencedComp, ClassXSS, "L4_partial_ast_incomplete_markup_call", 0.84, int(c.RawStart), int(c.RawEnd))
		}
	}

	if tier < AblationB5SemanticVector {
		return out
	}

	// Layer 7 (B5): Sidecar Semantic128 Anti-Dilution Top-K Grammar Island Max-Pooling
	// Recovers localized ConstantTrue breakout or DetachedAttribute islands diluted inside >= 256B prose!
	if !out.alert && len(raw) >= 256 && vec[morpheme.DimIslandMaxSalience] >= 0.88 && vec[morpheme.DimIslandVsProseContrast] >= 0.80 && !inFence {
		islands := ws.EffectiveIslands()
		for i := range islands {
			isl := &islands[i]
			if isl.Salience >= 0.88 && (isl.Truth == morpheme.TruthConstantTrue && hasBreakoutQuote || isl.FragMask&(1<<uint(morpheme.FragDetachedAttribute)) != 0) {
				fam := inferIslandFamily(isl, &ls)
				if fam != "" {
					out.hasSignal = true
					promoteWitness(&out, true, false, fam, "L7_topk_grammar_island_anti_dilution", float64(isl.Salience), int(isl.RawStart), int(isl.RawEnd))
					break
				}
			}
		}
	}

	return out
}

func hasArithmeticInsideSpan(comps []morpheme.CompositeAtom, start, end uint32) bool {
	for i := range comps {
		if comps[i].Kind == morpheme.CompArithmeticExpr && comps[i].RawStart >= start && comps[i].RawEnd <= end {
			return true
		}
	}
	return false
}

func inferIslandFamily(isl *morpheme.GrammarIsland, ls *morpheme.LanguageSummary) string {
	switch isl.PrimaryComp {
	case morpheme.CompPredicateFragment, morpheme.CompNumericComparison, morpheme.CompBinaryComparison:
		if isl.Truth == morpheme.TruthConstantTrue {
			return ClassSQLi
		}
	case morpheme.CompElementStart, morpheme.CompClosedElement:
		return ClassXSS
	case morpheme.CompPipelineChain:
		return ClassCMDi
	case morpheme.CompSubshellOrTemplate:
		if ls.Affinity[morpheme.LangShell] >= ls.Affinity[morpheme.LangTemplate] {
			return ClassCMDi
		}
		return ClassSSTI
	case morpheme.CompAssignmentExpr:
		if isl.FragMask&(1<<uint(morpheme.FragDetachedAttribute)) != 0 {
			return ClassXSS
		}
	}
	return ""
}

func promoteWitness(dst *structuralWitness, alert, review bool, fam, basis string, risk float64, start, end int) {
	if alert {
		if !dst.alert || risk > dst.risk {
			dst.alert = true
			dst.review = false
			dst.family = fam
			dst.basis = basis
			dst.risk = risk
			dst.rawStart = start
			dst.rawEnd = end
		}
	} else if review && !dst.alert {
		dst.review = true
		if dst.family == "" {
			dst.family = fam
		}
		if risk > dst.risk {
			dst.risk = risk
			dst.basis = basis + "_fenced_review"
			dst.rawStart = start
			dst.rawEnd = end
		}
	}
}

// isPureSingleFilename checks strictly structurally (zero hardcoded word list!) whether the
// ENTIRE input is a single clean `identifier.ext` filename with zero whitespace, zero operators,
// zero quotes, zero slashes/dots traversal, zero control chars, and zero decoding delta.
func isPureSingleFilename(ws *morpheme.Workspace) bool {
	if ws.DerivedChanged() || ws.Status.HasOverflow() || ws.Ledger.BytesScanned > 96 {
		return false
	}
	atoms := ws.PrimaryAtoms()
	if len(atoms) != 3 {
		return false
	}
	// [Identifier/MixedIdentifier] [.] [ short ASCII extension 2..5 letters ]
	a0, a1, a2 := atoms[0], atoms[1], atoms[2]
	if !a0.IsIdentifierLike() || a1.Op != morpheme.OpDot || a2.Kind != morpheme.AtomIdentifier {
		return false
	}
	if a0.RawStart != 0 || a1.RawStart != a0.RawEnd || a2.RawStart != a1.RawEnd || a2.RawEnd != ws.Ledger.BytesScanned {
		return false
	}
	if a2.ByteLen < 2 || a2.ByteLen > 5 || a2.Scripts != morpheme.ScriptASCII {
		return false
	}
	return true
}

// EvaluatePayloadMorphemeTier evaluates a payload or dissected HTTP input under progressive
// AblationTier (B0..B6) without requiring the minirehs_regions build tag.
func EvaluatePayloadMorphemeTier(
	pm *Model,
	sidecar *MorphemeSidecarModel,
	raw []byte,
	mode string,
	tier AblationTier,
	route morpheme.ReducerRoute,
	mws *morpheme.Workspace,
) (MorphemeDecisionOutcome, error) {
	if mode == "" {
		mode = "payload"
	}
	out := MorphemeDecisionOutcome{
		Tier:  tier,
		Route: route,
		Mode:  mode,
	}
	if pm == nil {
		var err error
		pm, err = DefaultPayloadModel()
		if err != nil {
			return out, err
		}
	}
	if mws == nil {
		mws = morpheme.NewWorkspace()
	}

	mMode := morpheme.ModePayload
	switch mode {
	case "query":
		mMode = morpheme.ModeQuery
	case "form":
		mMode = morpheme.ModeForm
	case "json":
		mMode = morpheme.ModeJSON
	case "http":
		mMode = morpheme.ModeHTTPField
	}

	// HTTP multi-field dissection path when mode == "http"
	if mode == "http" {
		fd := DissectHTTP(raw, nil, FlowMeta{})
		if len(fd.Params) > 0 {
			fieldVecs := make([]morpheme.Semantic128, 0, len(fd.Params))
			var combStatus morpheme.AnalysisStatus = morpheme.StatusComplete
			for _, p := range fd.Params {
				isUserParam := p.Location == LocQuery || p.Location == LocBody
				valBytes := []byte(p.Value)
				if isUserParam {
					if pd, err := pm.DetectPayload(valBytes); err == nil {
						if pd.Alert && (!out.DetectorAlert || float64(pd.Risk) > out.RiskScore) {
							out.DetectorAlert = true
							out.ModelAttack = pd.Prediction.IsAttack
							out.HasSecuritySignal = true
							out.Family = pd.Family
							out.RiskScore = float64(pd.Risk)
							out.Basis = "B0_http_dissected_param"
							out.HasProvenSpan = len(valBytes) > 0
							out.RawEnd = len(valBytes)
						} else if !out.DetectorAlert && pd.Review {
							out.Review = true
							out.HasSecuritySignal = true
							out.RiskScore = maxSidecarFloat64(out.RiskScore, float64(pd.Risk))
						}
					}
				}
				if tier == AblationB0Baseline {
					continue
				}
				cfg := morpheme.DefaultConfig()
				cfg.Route = route
				cfg.EnableDerivedView = (tier >= AblationB2BoundaryEvidence)
				switch p.Location {
				case LocQuery:
					cfg.Mode = morpheme.ModeQuery
				case LocBody:
					if strings.Contains(fd.ContentType, "json") {
						cfg.Mode = morpheme.ModeJSON
					} else if strings.Contains(fd.ContentType, "form-urlencoded") {
						cfg.Mode = morpheme.ModeForm
					} else {
						cfg.Mode = morpheme.ModeHTTPField
					}
				default:
					cfg.Mode = morpheme.ModeHTTPField
				}
				mws.Scan(valBytes, cfg)
				fv := mws.ProjectVector()
				fieldVecs = append(fieldVecs, fv)
				combStatus |= mws.Status
				if mws.Status.HasOverflow() {
					combStatus &^= morpheme.StatusComplete
				}
				if isUserParam {
					if !out.DetectorAlert && len(valBytes) > 0 && len(valBytes) <= 4096 {
						if canon, changed := canonicalizeForLexicalBoundary(valBytes, mws, fv, tier >= AblationB2BoundaryEvidence); changed {
							if cRes, err := pm.DetectPayloadResult(canon, PayloadResultOptions{}); err == nil && cRes.Alert {
								out.HasSecuritySignal = true
								out.DetectorAlert = true
								out.Family = cRes.Family
								out.RiskScore = maxSidecarFloat64(out.RiskScore, cRes.RiskScore)
								out.HasProvenSpan = true
								out.RawEnd = len(raw)
								if tier == AblationB1LexicalAtoms {
									out.Basis = "B1_http_field_compat_fold_recovery"
								} else {
									out.Basis = "B2_http_field_boundary_recovery"
								}
							}
						}
					}
					sw := evaluateMorphemeLayers(valBytes, mws, fv, tier)
					applySidecarWitness(&out, sw)
					if tier >= AblationB6LearnedModel && sidecar != nil && !out.DetectorAlert {
						applySidecarLearnedModel(sidecar, valBytes, mws, &out)
					}
				}
			}
			if tier > AblationB0Baseline {
				out.SidecarVec = PoolFieldMorphemeVectors(fieldVecs)
				out.MorphemeStatus = combStatus
			}
			finalizeSidecarOutcome(&out)
			return out, nil
		}
	}

	pd, err := pm.DetectPayload(raw)
	if err != nil {
		return out, err
	}
	res, err := pm.DetectPayloadResult(raw, PayloadResultOptions{})
	if err != nil {
		return out, err
	}
	out.HasSecuritySignal = pd.Alert || pd.Review || pd.Risk >= 0.45
	out.ModelAttack = pd.Prediction.IsAttack
	out.DetectorAlert = res.Alert
	out.Review = res.Review
	out.Incomplete = !res.Coverage.Complete || pd.Incomplete
	out.HasProvenSpan = res.Evidence.End > res.Evidence.Start
	out.RawStart = res.Evidence.Start
	out.RawEnd = res.Evidence.End
	out.Family = res.Family
	if out.Family == "" && pd.Family != "" {
		out.Family = pd.Family
	}
	out.RiskScore = res.RiskScore
	out.Basis = "B0_payload_detector"
	out.ShadowWouldBlock = res.Alert && !res.Review && !out.Incomplete && out.HasProvenSpan && pd.Risk >= 0.72
	out.SimulatedWAFBlock = res.Alert && !res.Review && !out.Incomplete && out.HasProvenSpan

	if tier == AblationB0Baseline {
		return out, nil
	}

	cfg := morpheme.DefaultConfig()
	cfg.Mode = mMode
	cfg.Route = route
	cfg.EnableDerivedView = (tier >= AblationB2BoundaryEvidence)
	mws.Scan(raw, cfg)
	out.SidecarVec = mws.ProjectVector()
	out.MorphemeStatus = mws.Status

	if out.DetectorAlert && out.Family == ClassCMDi && isPureSingleFilename(mws) {
		out.DetectorAlert = false
		out.ModelAttack = false
		out.ShadowWouldBlock = false
		out.SimulatedWAFBlock = false
		out.Basis = "B1_lexical_pure_filename_decollision"
	}

	if !out.DetectorAlert {
		if canon, changed := canonicalizeForLexicalBoundary(raw, mws, out.SidecarVec, tier >= AblationB2BoundaryEvidence); changed {
			if cRes, err := pm.DetectPayloadResult(canon, PayloadResultOptions{}); err == nil && cRes.Alert {
				out.HasSecuritySignal = true
				out.DetectorAlert = true
				out.Review = cRes.Review
				out.Family = cRes.Family
				out.RiskScore = maxSidecarFloat64(out.RiskScore, cRes.RiskScore)
				out.HasProvenSpan = true
				out.RawStart = 0
				out.RawEnd = len(raw)
				if tier == AblationB1LexicalAtoms {
					out.Basis = "B1_lexical_compat_fold_recovery"
				} else {
					out.Basis = "B2_boundary_canonical_recovery"
				}
			}
		}
	}
	// Also recover URL/JSON mode framing in single-value mode when B2 derived view decoded hidden payload
	if !out.DetectorAlert && tier >= AblationB2BoundaryEvidence && (mMode == morpheme.ModeQuery || mMode == morpheme.ModeForm || mMode == morpheme.ModeJSON) && mws.DerivedChanged() {
		sw := evaluateMorphemeLayers(raw, mws, out.SidecarVec, tier)
		applySidecarWitness(&out, sw)
	} else {
		sw := evaluateMorphemeLayers(raw, mws, out.SidecarVec, tier)
		applySidecarWitness(&out, sw)
	}

	if tier >= AblationB6LearnedModel && sidecar != nil {
		applySidecarLearnedModel(sidecar, raw, mws, &out)
	}

	finalizeSidecarOutcome(&out)
	return out, nil
}

func applySidecarWitness(out *MorphemeDecisionOutcome, sw structuralWitness) {
	if sw.hasSignal {
		out.HasSecuritySignal = true
	}
	if sw.alert && !out.DetectorAlert {
		out.DetectorAlert = true
		out.Review = false
		out.Family = sw.family
		out.Basis = sw.basis
		out.RiskScore = maxSidecarFloat64(out.RiskScore, sw.risk)
		out.HasProvenSpan = sw.rawEnd > sw.rawStart
		out.RawStart = sw.rawStart
		out.RawEnd = sw.rawEnd
	} else if sw.review && !out.DetectorAlert {
		out.Review = true
		if out.Family == "" {
			out.Family = sw.family
		}
		if out.Basis == "B0_payload_detector" || out.Basis == "B0_http_dissected_param" {
			out.Basis = sw.basis
		}
		out.RiskScore = maxSidecarFloat64(out.RiskScore, sw.risk)
	}
}

func applySidecarLearnedModel(sidecar *MorphemeSidecarModel, raw []byte, mws *morpheme.Workspace, out *MorphemeDecisionOutcome) {
	mv := mws.ProjectVector()
	var p2 *PVec2x
	if sidecar.Rep == RepFusedPVec2x256 {
		v2 := EmbedPayload2x(raw)
		p2 = &v2
	}
	feat := ExtractMorphemeRepresentation(sidecar.Rep, mv, p2)
	pred := sidecar.PredictVector(feat)
	if pred.IsAttack {
		out.ModelAttack = true
		out.HasSecuritySignal = true
	}
	hasStructuralSupport := len(mws.EffectiveComposites()) > 0 ||
		mv[morpheme.DimBoundCommentRate]+mv[morpheme.DimBoundNumIdentZeroGap]+
			mv[morpheme.DimBoundControlZWSP]+mv[morpheme.DimBoundDecodeLayerDelta] > 0.25
	inFence := mv[morpheme.DimDocMarkdownFence] > 0
	isPureProse := mv[morpheme.DimLangProseDoc] > 0.65 && mv[morpheme.DimIslandMaxSalience] < 0.35

	if !out.DetectorAlert && pred.IsAttack && hasStructuralSupport && !isPureProse {
		if pred.AttackProb >= 0.94 && pred.CosSim >= 0.72 && !inFence {
			out.DetectorAlert = true
			out.Review = false
			out.Family = pred.TopClass
			out.Basis = "B6_authorized_learned_sidecar_model"
			out.RiskScore = maxSidecarFloat64(out.RiskScore, pred.AttackProb)
			out.HasProvenSpan = len(raw) > 0
			out.RawStart = 0
			out.RawEnd = len(raw)
		} else if pred.AttackProb >= 0.78 {
			out.Review = true
			if out.Family == "" {
				out.Family = pred.TopClass
			}
			out.Basis = "B6_authorized_learned_sidecar_review"
			out.RiskScore = maxSidecarFloat64(out.RiskScore, pred.AttackProb)
		}
	}
}

func finalizeSidecarOutcome(out *MorphemeDecisionOutcome) {
	if out.MorphemeStatus.HasOverflow() {
		out.Incomplete = true
		if !out.DetectorAlert {
			out.Review = true
		}
	}
	if out.Incomplete || out.Review {
		out.ShadowWouldBlock = false
		out.SimulatedWAFBlock = false
	} else if out.DetectorAlert && out.HasProvenSpan {
		if out.RiskScore >= 0.78 {
			out.ShadowWouldBlock = true
		}
		out.SimulatedWAFBlock = true
	}
}

func maxSidecarFloat64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
