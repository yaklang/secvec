//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPSemanticRankModel combines a fixed payload teacher with request
// forests trained on out-of-fold field observations. Its output ranks
// evidence only. No model is embedded or loaded by default.
type HTTPSemanticRankModel struct {
	payload    *PayloadSemanticRankModel
	forests    []*rankForest
	projection httpSemanticProjection
	needsKeys  bool
}

// Derive the projection from every reachable split, including all replicas.
// These are execution choices only. Eligibility, decoding and evidence are
// independent of the coordinates used by the forest.
type httpSemanticProjection uint8

const (
	httpNeedsSequence httpSemanticProjection = 1 << iota
	httpNeedsTeacher
	httpNeedsContext
	httpNeedsPeers

	httpProjectionWire  httpSemanticProjection = 0
	httpProjectionLocal                        = httpNeedsSequence | httpNeedsTeacher
	httpProjectionFull                         = httpProjectionLocal | httpNeedsContext | httpNeedsPeers
)

func httpProjectionFor(feature uint16) httpSemanticProjection {
	switch {
	case feature < 88:
		return httpProjectionWire
	case feature < 104:
		return httpNeedsSequence
	case feature >= 161 && feature < 191:
		return httpProjectionLocal
	case feature < 358:
		return httpNeedsContext
	default:
		return httpProjectionFull
	}
}

// DecodeHTTPSemanticRankModel accepts an SVHSRM01 bundle. The little-endian
// replica count is followed by the SHA-256 of the exact SVSEMR01 file,
// length-prefixed SVHSRF01 forests, then the checksum of the preceding
// bytes. Checksums catch accidental mix-ups. Load only trusted models.
func DecodeHTTPSemanticRankModel(data []byte, payload *PayloadSemanticRankModel) (*HTTPSemanticRankModel, error) {
	b, n := rankHeader(data, "SVHSRM01")
	invalid := errors.New("secvec: invalid HTTP semantic bundle or payload model mismatch")
	if n == 0 || len(b) < sha256.Size || payload == nil || payload.joint == nil || !bytes.Equal(b[:sha256.Size], payload.digest[:]) {
		return nil, invalid
	}
	b = b[sha256.Size:]
	m := &HTTPSemanticRankModel{payload: payload, forests: make([]*rankForest, n), projection: httpProjectionWire}
	for i := range m.forests {
		f := b.next("SVHSRF01", len(httpSemanticVector{}))
		if f == nil || f.weak != 0 || f.decision != 0 || f.high != 0 {
			return nil, invalid
		}
		for _, tree := range f.trees {
			for _, node := range tree {
				if node.feature == httpParamLeaf {
					continue
				}
				if node.feature >= httpSemanticFeatures {
					return nil, invalid
				}
				m.projection |= httpProjectionFor(node.feature)
			}
		}
		m.forests[i] = compileRankForest(f)
		m.needsKeys = m.needsKeys || m.forests[i].fallback == nil
	}
	if len(b) != 0 {
		return nil, invalid
	}
	return m, nil
}

// HTTPSemanticField describes a selected value in the request. Margin
// is the median of the request forests' raw outputs. It is neither a
// calibrated probability nor an attribution of the native alert.
type HTTPSemanticField struct {
	Available  bool                `json:"available"`
	Index      int                 `json:"index"`
	Rank       int                 `json:"rank"`
	Location   ParamLocation       `json:"location,omitempty"`
	Margin     float64             `json:"margin"`
	Declared   ragel.FieldEncoding `json:"declared"`
	Hypothesis bool                `json:"hypothesis"`
	Candidates ragel.FieldSet      `json:"candidates"`
	Terminal   ragel.FieldSet      `json:"terminal"`
}

// HTTPSemanticRanking reports all retained slots, including those without
// a score. Best is the highest scoring value. Bound records only an exact
// match to the native evidence field. Scores can exist on partial requests.
// Always check DetectionResult.Coverage and Unavailable separately.
type HTTPSemanticRanking struct {
	Values      int               `json:"values"`
	Identifiers int               `json:"identifiers"`
	Scalars     int               `json:"scalars"`
	Unavailable int               `json:"unavailable"`
	Scored      int               `json:"scored"`
	Best        HTTPSemanticField `json:"best"`
	Bound       HTTPSemanticField `json:"bound"`
}

// HTTPSemanticWorkspace is single-owner storage for one HTTP processing
// lane. Its zero value is ready. It retains scratch for selected values,
// never a borrowed field view. Do not copy a workspace after first use.
type HTTPSemanticWorkspace struct {
	work     HTTPRegionWorkspace
	state    httpSemanticState
	teacher  *PayloadSemanticRankModel
	limits   HTTPInterpretationLimits
	selected bool
	exported []semanticFieldInput
}

// HTTPInterpretationLimits bounds the syntax and source mapping work
// for each field interpretation. Zero values retain the scanner defaults.
// These limits apply before selection. They do not raise the HTTP byte,
// field or Top-K budgets.
type HTTPInterpretationLimits struct {
	// MaxFieldEdits counts runs of substitutions, up to ragel.MaxFieldEditRuns.
	MaxFieldEdits int
	// MaxTokens counts tokens per track, up to ragel.MaxSyntaxTokens.
	MaxTokens int
}

// SetInterpretationLimits applies to subsequent observations on this
// workspace. More complete mappings or longer token tracks can change
// syntax coverage, which fields can be scored and their semantic ranking.
// Keep the same limits when comparing model scores or training exports.
// An invalid setting leaves the previous configuration in effect.
func (w *HTTPSemanticWorkspace) SetInterpretationLimits(limits HTTPInterpretationLimits) error {
	if w == nil || limits.MaxFieldEdits < 0 || limits.MaxFieldEdits > ragel.MaxFieldEditRuns ||
		limits.MaxTokens < 0 || limits.MaxTokens > ragel.MaxSyntaxTokens {
		return errors.New("secvec: invalid HTTP interpretation limits")
	}
	if w.limits != limits {
		w.limits = limits
		w.teacher = nil // reconfigure the observer even when reusing the same model
	}
	return nil
}

// SetFramingOptions configures the same HTTP framing contract as DetectInto.
func (w *HTTPSemanticWorkspace) SetFramingOptions(o HTTPFramingOptions) {
	w.work.SetFramingOptions(o)
}

// SetByteBudget applies the same field reservation as HTTPRegionWorkspace.
func (w *HTTPSemanticWorkspace) SetByteBudget(b HTTPByteBudget) error {
	return w.work.SetByteBudget(b)
}

// Close releases retained buffers and scanner resources.
func (w *HTTPSemanticWorkspace) Close() error {
	if w == nil {
		return nil
	}
	err := w.work.Close()
	*w = HTTPSemanticWorkspace{}
	return err
}

// DetectSemanticResultInto uses one request dissection. Only retained
// values with complete raw, declared and competing interpretations can
// be ranked. The teacher runs only for forests using interpretation
// scores or their peer aggregates.
// The auxiliary ranking does not change native decisions,
// scores, evidence, policy or coverage. No value is scanned a second time.
func (d *HTTPDetector) DetectSemanticResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPSemanticWorkspace, input HTTPInputState, m *HTTPSemanticRankModel) (DetectionResult, HTTPSemanticRanking, error) {
	var empty HTTPSemanticRanking
	if w != nil {
		w.selected = false
	}
	if w == nil || m == nil || m.payload == nil || len(m.forests) == 0 {
		out := DetectionResult{Review: true}
		out.Coverage.InputBytes = len(raw)
		out.summarize()
		return out, empty, errors.New("secvec: HTTP semantic workspace and model required")
	}
	r, err := w.observe(d, raw, cfg, profile, input, m.payload, m.projection)
	if err != nil {
		return r, empty, err
	}
	rank := m.rank(&w.work, &r)
	w.selected = true
	return r, rank, w.state.values.visit(&w.work, raw)
}

func (w *HTTPSemanticWorkspace) observe(d *HTTPDetector, raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, input HTTPInputState, teacher *PayloadSemanticRankModel, projection httpSemanticProjection) (DetectionResult, error) {
	if w.state.values != nil {
		w.state.values.reset()
	}
	// Only these dependencies change the scanning options. Field metadata,
	// global features and local differences use the native observations.
	if w.teacher != teacher || (projection^w.state.projection)&httpProjectionLocal != 0 {
		o := rankInterpretationOptions(teacher.grid || w.state.values != nil)
		o.MaxFieldEdits, o.MaxTokens = w.limits.MaxFieldEdits, w.limits.MaxTokens
		// Detached readings need all 384 coordinates and sketches. They do
		// not change which teachers or request features need evaluation.
		o.FieldGrams = projection&httpNeedsTeacher != 0 || w.state.values != nil
		if !o.FieldGrams {
			// Still parse every configured interpretation. The syntax,
			// mappings, profiles and all coverage limits decide whether
			// the wire value can be ranked. A request model can also
			// consume raw transitions independently of the teacher.
			o.Sequence, o.Footprint = projection&httpNeedsSequence != 0, false
			o.SQLRelations, o.MarkupRelations, o.JavaScriptRelations = false, false, false
		}
		if err := w.work.SetStructureOptions(HTTPStructureOptions{Mode: HTTPStructureAll, CookiePercent: true, Track: o}); err != nil {
			out := DetectionResult{Review: true}
			out.Coverage.InputBytes = len(raw)
			out.summarize()
			return out, err
		}
		w.teacher = teacher
		w.work.semantic = &w.state
	}
	// One workspace may alternate between models bound to the same
	// teacher and full training exports.
	w.state.projection = projection
	// The request prefix also consumes the raw sequence independently
	// of the teacher. Value observers need the complete public schema.
	w.state.plan = teacher.terminal | projectSequence
	if w.state.values != nil {
		w.state.plan = projectAll
	}
	return d.DetectResultInto(raw, cfg, profile, &w.work, input)
}

type httpSemanticState struct {
	facts            ragel.SyntaxFacts
	readings, suffix ragel.Interpretations
	values           *httpObservedValues
	slots            []*httpSemanticSlot
	names            []semanticSyntax
	projection       httpSemanticProjection
	plan             interpretationPlan
}

type httpSemanticSlot struct {
	syntax               semanticSyntax
	available            bool
	scalar               bool
	declared             ragel.FieldEncoding
	candidates, terminal ragel.FieldSet
	shared               ragel.FieldSet
	parts                httpValueParts
	vector               httpSemanticVector
	sequence             [16]float32
}

type httpSemanticPart struct {
	x              InterpretationVector
	grams          ragel.FieldGrams
	changes, bytes uint32
	language       ragel.SyntaxLanguage
}

// A retained identifier or value can own native evidence even if it
// cannot be ranked. Preserve its detached syntax independently.
type semanticSyntax struct {
	value   DetectionSyntax
	present bool
}

func semanticFieldSyntax(w *HTTPRegionWorkspace, index int, scanned bool) (semanticSyntax, ragel.FieldEncoding) {
	a := &w.views.fields[index]
	if !scanned || a.privateSyntax {
		return semanticSyntax{}, 0
	}
	cookie := w.frame.batch.slots[index].loc == LocCookie
	tracks, field, primary := w.structure.buffers.input.selectTracks(&w.semantic.facts, cookie && a.argument == 0)
	t := tracks[primary]
	if t == nil {
		return semanticSyntax{}, 0
	}
	v := DetectionSyntax{Track: primary, Languages: t.Languages, Alternatives: t.Alternatives,
		Status: t.Status, Bytes: t.Bytes, Processed: t.Processed}
	var declared ragel.FieldEncoding
	if field != nil {
		declared = field.Encoding
		v.Limited = field.MapLimited || field.ErrorAt >= 0
		v.FieldHypothesis = cookie && declared != ragel.FieldIdentity
	}
	for _, summary := range tracks {
		if summary != nil && summary.Status.Incomplete() {
			v.Limited = true
		}
	}
	return semanticSyntax{value: v, present: true}, declared
}

func (s *httpSemanticState) syntax(w *HTTPRegionWorkspace, rank int) semanticSyntax {
	ranks := w.top.Finish()
	if w.out[rank].Identifier {
		idRanks := w.identifiers.top.Finish()
		idx := rank - len(ranks)
		if idx < 0 || idx >= len(idRanks) {
			return semanticSyntax{}
		}
		slot := idRanks[idx].Slot
		if slot < 0 || slot >= len(s.names) {
			return semanticSyntax{}
		}
		return s.names[slot]
	}
	if rank < 0 || rank >= len(ranks) {
		return semanticSyntax{}
	}
	slot := ranks[rank].Slot
	if slot < 0 || slot >= len(s.slots) || s.slots[slot] == nil {
		return semanticSyntax{}
	}
	return s.slots[slot].syntax
}

// Capture before lane reuse, after the bounded heap has accepted the
// field. Each eviction replaces only that slot. Defer all forest walks
// until final selection. Previously allocated parts are never read for
// modes outside this value's mask.
func (s *httpSemanticState) capture(w *HTTPRegionWorkspace, slot, index int, scanned bool) {
	for len(s.slots) <= slot {
		s.slots = append(s.slots, new(httpSemanticSlot))
	}
	dst := s.slots[slot]
	dst.available, dst.scalar = false, false
	dst.syntax, dst.declared = semanticFieldSyntax(w, index, scanned)
	a := &w.views.fields[index]
	if !a.semanticValue() {
		return
	}
	// Broken or conflicting scalar fields are gaps too. Count only
	// intact scalars as deliberately unscored.
	dst.scalar = a.fastScalar
	if dst.scalar || !dst.syntax.present {
		return
	}
	var v payloadReadings
	w.structure.buffers.inputs().load(&v, &s.readings)
	state := v.inspect()
	dst.shared = 0
	dst.candidates, dst.terminal = state.alternatives()
	mask := dst.mask()
	needParts := s.projection&httpNeedsTeacher != 0 || s.values != nil
	// An unusable declared or competing view makes the entire value
	// unavailable. Check all of them before materializing even the raw one.
	for i := range v {
		if mask&(1<<i) == 0 {
			continue
		}
		if !state[i].complete || needParts && v[i].Grams == nil {
			return
		}
		if needParts && i != 0 && v[i].Summary == v[0].Summary && !state[i].changed {
			// An unforked decoder observed precisely the raw bytes.
			dst.shared |= 1 << i
		}
	}
	dst.available = true
	if !needParts {
		if s.projection&httpNeedsSequence != 0 {
			// The sequence is borrowed. Capture the suffix before the
			// scanner moves to the next field, even after an eviction.
			var block [32]float32
			if v[0].Sequence != nil {
				sequenceBlock(block[:], v[0].Summary, v[0].Sequence)
			}
			copy(dst.sequence[:], block[16:])
		}
		return
	}
	captureHTTPParts(&dst.parts, &v, mask&^dst.shared, s.plan)
}

// Each part is detached from the lane before reuse. Slots only own
// readings selected by their current mask.
func captureHTTPParts(parts *httpValueParts, v *payloadReadings, mask ragel.FieldSet, plan interpretationPlan) {
	for i := range v {
		if mask&(1<<i) == 0 {
			continue
		}
		if parts[i] == nil {
			parts[i] = new(httpSemanticPart)
		}
		p := parts[i]
		p.x = InterpretationVector{}
		p.x.projectSelected(&v[i], plan)
		p.grams = *v[i].Grams
		p.language, p.bytes = v[i].Summary.Languages, v[i].Profile.Bytes
		p.changes = 0
		if f := v[i].Mapping; f != nil {
			p.changes = f.Changes
		}
	}
}

func (s *httpSemanticSlot) mask() ragel.FieldSet { return 1 | 1<<s.declared | s.candidates }

func (s *httpSemanticSlot) part(i ragel.FieldEncoding) *httpSemanticPart {
	if s.shared&(1<<i) != 0 {
		return s.parts[0]
	}
	return s.parts[i]
}

func (m *HTTPSemanticRankModel) score(x *httpSemanticVector) float64 {
	return m.scoreFeatures(x[:])
}

func (m *HTTPSemanticRankModel) scoreFeatures(x []float32) float64 {
	var v [maxRankReplicas]float64
	var k rankKeys
	if m.needsKeys {
		k.encode(x)
	}
	for j, f := range m.forests {
		v[j] = f.score(x, &k)
	}
	n := len(m.forests)
	slices.Sort(v[:n])
	return v[n/2]
}

// Projection is shared with the offline out-of-fold exporter. The
// request-level forest is never an input to its own features.
func projectHTTPValues(w *HTTPRegionWorkspace, teacher *PayloadSemanticRankModel, dst *HTTPSemanticWorkspace) (q HTTPSemanticRanking, peers httpSemanticPeers) {
	ranks := w.top.Finish()
	for j := range w.out {
		v := &w.out[j]
		if v.Identifier {
			q.Identifiers++
			continue
		}
		q.Values++
		if j >= len(ranks) {
			q.Unavailable++
			continue
		}
		slotIdx := ranks[j].Slot
		if slotIdx < 0 || slotIdx >= len(w.semantic.slots) || w.semantic.slots[slotIdx] == nil {
			q.Unavailable++
			continue
		}
		s := w.semantic.slots[slotIdx]
		if !s.available {
			if s.scalar {
				q.Scalars++
			} else {
				q.Unavailable++
			}
			continue
		}
		if w.semantic.projection != httpProjectionWire {
			var in semanticMeasurements
			in.observe(w, v, s, teacher)
			in.project(&s.vector, &v.Vector, &w.global, w.semantic.projection)
			if dst != nil {
				dst.exported = append(dst.exported, semanticFieldInput{
					source:    HTTPSemanticSource{Index: v.Index, Rank: j + 1, Location: v.Location, Container: traceContainer(v.Location, w.views.fields[v.Index].container), Framing: in.container, Wire: w.resultSpans[v.Index]},
					parameter: w.views.observed[j], readings: in,
				})
			}
			if w.semantic.projection&httpNeedsPeers != 0 {
				peers.add(&s.vector)
			}
		}
		q.Scored++
	}
	return
}

func (m *HTTPSemanticRankModel) rank(w *HTTPRegionWorkspace, r *DetectionResult) HTTPSemanticRanking {
	q, peers := projectHTTPValues(w, m.payload, nil)
	ranks := w.top.Finish()
	for j := range w.out {
		v := &w.out[j]
		if v.Identifier {
			continue
		}
		if j >= len(ranks) {
			continue
		}
		slotIdx := ranks[j].Slot
		if slotIdx < 0 || slotIdx >= len(w.semantic.slots) || w.semantic.slots[slotIdx] == nil {
			continue
		}
		s := w.semantic.slots[slotIdx]
		if !s.available {
			continue
		}
		var margin float64
		switch m.projection {
		case httpProjectionWire:
			margin = m.scoreFeatures(v.Vector[:88])
		case httpNeedsSequence:
			margin = m.scoreFeatures(s.vector[:104])
		case httpProjectionLocal:
			margin = m.scoreFeatures(s.vector[:191])
		case httpProjectionFull:
			peers.finish(&s.vector, q.Scored, len(w.out))
			margin = m.score(&s.vector)
		default:
			margin = m.scoreFeatures(s.vector[:358])
		}
		f := HTTPSemanticField{Available: true, Index: v.Index, Rank: j + 1, Location: v.Location,
			Margin: margin, Declared: s.declared, Hypothesis: v.Location == LocCookie && s.declared != ragel.FieldIdentity, Candidates: s.candidates, Terminal: s.terminal}
		if !q.Best.Available || f.Margin > q.Best.Margin {
			q.Best = f
		}
		if a := r.Evidence.Field; a != nil && a.Index == v.Index && a.Rank == j+1 && a.Location == v.Location && a.Component == "value" {
			q.Bound = f
		}
	}
	return q
}

// HTTPSemanticSelection is detached from the request and workspace.
// Fields are in rank order. Spans are indexed by the original field index.
type HTTPSemanticSelection struct {
	Fields []HTTPRegion
	Spans  []HTTPFieldSpan
}

// Selection copies the last completed ranking for inspection. Call it
// during value delivery or before starting another request. The hot path
// does not build this snapshot. Field names may contain private data.
func (w *HTTPSemanticWorkspace) Selection() HTTPSemanticSelection {
	if w == nil || !w.selected {
		return HTTPSemanticSelection{}
	}
	fields := slices.Clone(w.work.out)
	for i := range fields {
		fields[i].Name = strings.Clone(fields[i].Name)
	}
	return HTTPSemanticSelection{Fields: fields, Spans: slices.Clone(w.work.resultSpans)}
}

// HTTPSemanticProjection describes one selected rank. Available means
// a field observation qualified for evaluation. HasTransitions indicates
// that the active plan requested the sixteen transition coordinates.
type HTTPSemanticProjection struct {
	Index                     int
	Available, HasTransitions bool
	Declared                  ragel.FieldEncoding
	Syntax                    DetectionSyntax
	Transitions               [16]float32
}

// FieldObservation reads the numeric facts at a one-based rank without
// copying the full selection. A retained key or a scalar may have no
// semantic evidence. False reports a missing rank or an inactive result.
func (w *HTTPSemanticWorkspace) FieldObservation(rank int) (HTTPSemanticProjection, bool) {
	if w == nil || !w.selected || rank < 1 || rank > len(w.work.out) {
		return HTTPSemanticProjection{}, false
	}
	v := &w.work.out[rank-1]
	item := HTTPSemanticProjection{Index: v.Index}
	if v.Identifier {
		return item, true
	}
	ranks := w.work.top.Finish()
	if rank > len(ranks) {
		return HTTPSemanticProjection{}, false
	}
	r := ranks[rank-1]
	if r.Index != v.Index || uint(r.Slot) >= uint(len(w.state.slots)) {
		return HTTPSemanticProjection{}, false
	}
	s := w.state.slots[r.Slot]
	if s == nil || !s.available {
		return item, true
	}
	item.Available, item.Syntax, item.Declared = true, s.syntax.value, s.declared
	if w.state.projection&httpNeedsSequence != 0 {
		item.HasTransitions = true
		copy(item.Transitions[:], s.vector[88:104])
	}
	return item, true
}
