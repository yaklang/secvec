package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
)

// MorphemeSidecarVersion tags the experimental sidecar feature & ablation contract.
// Existing PVec (64d), PVec2x (128d), and PVec4x (256d) coordinates are 100% untouched.
const MorphemeSidecarVersion = morpheme.Version

// AblationTier enumerates the controlled progressive experimental groups (Section 14):
//
//   - AblationB0Baseline:           Native detector of the evaluated revision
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
	cfg.DeclaredOnly = mode != morpheme.ModePayload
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

func fieldMode(loc ParamLocation, container uint8) morpheme.InputMode {
	switch {
	case loc == LocQuery:
		return morpheme.ModeQuery
	case container == httpJSON:
		return morpheme.ModeJSON
	case container == httpForm:
		return morpheme.ModeForm
	default:
		return morpheme.ModeHTTPField
	}
}

// FieldExecution describes the native path in a diagnostic replay. The
// offline X-ray may construct additional evidence. A missing morpheme
// observation means the lazy observer was not requested, not a negative
// match. The two hit counts are distinct compiled rules on each track.
type FieldExecution struct {
	Route      string `json:"route,omitempty"`
	ZeroSignal bool   `json:"zero_signal,omitempty"`
	Minirehs   bool   `json:"minirehs_stream,omitempty"`
	Decoded    bool   `json:"decoded,omitempty"`
	Layers     int    `json:"layers,omitempty"`
	Morpheme   bool   `json:"morpheme_materialized,omitempty"`
	Status     uint16 `json:"morpheme_status,omitempty"`
	RawHits    int    `json:"raw_hits,omitempty"`
	NormHits   int    `json:"normalized_hits,omitempty"`
}

// MorphemeHTTPField describes one complete input value for offline
// diagnostics. Wire is empty when only a dissector value is available.
// Raw may borrow the request, and must not be retained across requests.
type MorphemeHTTPField struct {
	Execution  *FieldExecution
	Index      int
	Location   ParamLocation
	Mode       morpheme.InputMode
	Raw        []byte
	Wire       HTTPFieldSpan
	Attributed bool
}

func morphemeParameter(loc ParamLocation, m *httpFieldMeta) bool {
	return (loc == LocQuery || loc == LocBody) && m.semanticValue() &&
		!m.filename && !m.fileContent && (!m.residual && m.invalidEscapes == 0 || m.island.percentLiteral) &&
		(loc == LocQuery || m.container == httpForm || m.container == httpJSON || m.container == httpMultipart || m.container == httpOpaque && (m.markdown || m.plainText))
}

// DissectMorphemeFields is the detector-independent diagnostic path. It
// returns field-relative coordinates only. Neither a request line, a
// header nor the entire request is a fallback parameter.
func DissectMorphemeFields(raw []byte) []MorphemeHTTPField {
	var views httpParamViews
	fd := dissectHTTPOwned(raw, nil, FlowMeta{}, &views)
	var out []MorphemeHTTPField
	for i, p := range fd.Params {
		if i >= len(views.fields) || !morphemeParameter(p.Location, &views.fields[i]) {
			continue
		}
		out = append(out, MorphemeHTTPField{Index: i, Location: p.Location, Mode: fieldMode(p.Location, views.fields[i].container), Raw: []byte(p.Value)})
	}
	return out
}

// InspectMorphemeFields selects the attributed value or, for exploration,
// the most salient single value. In the latter case Attributed stays false.
// All offsets in the returned workspace are relative to the selected Raw.
// Every field has a separate transport scope and contributes to the overflow
// count, even if a different field wins. The returned workspace may be scratch.
func InspectMorphemeFields(fields []MorphemeHTTPField, cfg morpheme.Config, scratch *morpheme.Workspace) (selected *MorphemeHTTPField, view *morpheme.Workspace, overflows int) {
	if scratch == nil {
		scratch = morpheme.NewWorkspace()
	}
	if len(fields) == 0 {
		scratch.Scan(nil, cfg)
		return nil, scratch, 0
	}
	var best float32
	for i := range fields {
		if scratch == nil {
			scratch = morpheme.NewWorkspace()
		}
		f := &fields[i]
		f.ScanInto(scratch, cfg)
		if scratch.Status.HasOverflow() {
			overflows++
		}
		score := scratch.ProjectCoreVector()[morpheme.DimIslandMaxSalience]
		if selected == nil || f.Attributed || !selected.Attributed && score > best {
			view, scratch = scratch, view
			selected, best = f, score
		}
	}
	return
}

// ScanInto runs precisely one declared transport view for this value.
// The explicit barrier flushes pending delimiters and decoder state.
func (f MorphemeHTTPField) ScanInto(w *morpheme.Workspace, cfg morpheme.Config) {
	cfg.Mode, cfg.DeclaredOnly = f.Mode, true
	w.Reset(cfg)
	w.FeedChunk(f.Raw)
	w.InsertTransportBoundary()
	w.Finish()
}

// EmbedHTTPMorphemeSidecar pools isolated parameter observations. The
// pooled vector is never evidence of a relation or a family.
func EmbedHTTPMorphemeSidecar(rawReq []byte, ws *morpheme.Workspace) (morpheme.Semantic128, morpheme.AnalysisStatus) {
	if ws == nil {
		ws = morpheme.NewWorkspace()
	}
	return projectMorphemeFields(DissectMorphemeFields(rawReq), ws, morpheme.DefaultConfig(), nil)
}

func projectMorphemeFields(fields []MorphemeHTTPField, w *morpheme.Workspace, cfg morpheme.Config, visit func([]byte, morpheme.Semantic128)) (morpheme.Semantic128, morpheme.AnalysisStatus) {
	vectors := make([]morpheme.Semantic128, 0, len(fields))
	status := morpheme.StatusComplete
	for _, f := range fields {
		f.ScanInto(w, cfg)
		v := w.ProjectVector()
		vectors = append(vectors, v)
		status |= w.Status
		if visit != nil {
			visit(f.Raw, v)
		}
	}
	if status.IsIncomplete() {
		status &^= morpheme.StatusComplete
	}
	return PoolFieldMorphemeVectors(vectors), status
}
