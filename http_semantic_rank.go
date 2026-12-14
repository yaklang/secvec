//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPSemanticRankModel combines a fixed payload teacher with request
// forests trained on out-of-fold field observations. Its output ranks
// evidence only. No model is embedded or loaded by default.
type HTTPSemanticRankModel struct {
	payload *PayloadSemanticRankModel
	forests []*rankForest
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
	m := &HTTPSemanticRankModel{payload: payload, forests: make([]*rankForest, n)}
	for i := range m.forests {
		f := b.next("SVHSRF01", len(httpSemanticVector{}))
		if f == nil || f.weak != 0 || f.decision != 0 || f.high != 0 {
			return nil, invalid
		}
		for _, tree := range f.trees {
			for _, node := range tree {
				if node.feature >= httpSemanticFeatures && node.feature != httpParamLeaf {
					return nil, invalid
				}
			}
		}
		m.forests[i] = compileRankForest(f)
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
	work    HTTPRegionWorkspace
	state   httpSemanticState
	teacher *PayloadSemanticRankModel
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

// DetectSemanticResultInto uses one request dissection. The teacher
// scores only retained values with complete raw, declared and competing
// interpretations. The auxiliary ranking does not change native decisions,
// scores, evidence, policy or coverage. No value is scanned a second time.
func (d *HTTPDetector) DetectSemanticResultInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPSemanticWorkspace, input HTTPInputState, m *HTTPSemanticRankModel) (DetectionResult, HTTPSemanticRanking, error) {
	var empty HTTPSemanticRanking
	if w == nil || m == nil || m.payload == nil || len(m.forests) == 0 {
		out := DetectionResult{Review: true}
		out.Coverage.InputBytes = len(raw)
		out.summarize()
		return out, empty, errors.New("secvec: HTTP semantic workspace and model required")
	}
	r, err := w.observe(d, raw, cfg, profile, input, m.payload)
	if err != nil {
		return r, empty, err
	}
	return r, m.rank(&w.work, &r), nil
}

func (w *HTTPSemanticWorkspace) observe(d *HTTPDetector, raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, input HTTPInputState, teacher *PayloadSemanticRankModel) (DetectionResult, error) {
	if w.teacher != teacher {
		o := rankInterpretationOptions(teacher.grid)
		o.FieldGrams = true
		if err := w.work.SetStructureOptions(HTTPStructureOptions{Mode: HTTPStructureAll, CookiePercent: true, Track: o}); err != nil {
			out := DetectionResult{Review: true}
			out.Coverage.InputBytes = len(raw)
			out.summarize()
			return out, err
		}
		w.teacher = teacher
		w.work.semantic = &w.state
	}
	return d.DetectResultInto(raw, cfg, profile, &w.work, input)
}

type httpSemanticState struct {
	slots []*httpSemanticSlot
	names []semanticSyntax
}

type httpSemanticSlot struct {
	syntax               semanticSyntax
	available            bool
	scalar               bool
	declared             ragel.FieldEncoding
	candidates, terminal ragel.FieldSet
	shared               ragel.FieldSet
	parts                [len(payloadReadings{})]*httpSemanticPart
	vector               httpSemanticVector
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
	tracks, field, primary := structureSummaries(w.embed.sc, cookie && a.argument == 0)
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

func (s *httpSemanticState) captureName(w *HTTPRegionWorkspace, slot, index int, scanned bool) {
	for len(s.names) <= slot {
		s.names = append(s.names, semanticSyntax{})
	}
	s.names[slot], _ = semanticFieldSyntax(w, index, scanned)
}

func (s *httpSemanticState) syntax(w *HTTPRegionWorkspace, rank int) *DetectionSyntax {
	ranks := w.top.Finish()
	var h semanticSyntax
	if w.out[rank].Identifier {
		h = s.names[w.identifiers.top.Finish()[rank-len(ranks)].Slot]
	} else {
		h = s.slots[ranks[rank].Slot].syntax
	}
	if !h.present {
		return nil
	}
	return &h.value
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
	if a.broken || a.conflict || a.overflow || a.truncated || a.unfolded || a.noTrack || a.component != httpValueOnly {
		return
	}
	// Broken or conflicting scalar fields are gaps too. Count only
	// intact scalars as deliberately unscored.
	dst.scalar = a.fastScalar
	if dst.scalar || !dst.syntax.present {
		return
	}
	var v payloadReadings
	for i := range v {
		v[i], _ = w.embed.sc.FieldView(ragel.FieldEncoding(i))
	}
	state := v.inspect()
	dst.shared = 0
	dst.candidates, dst.terminal = state.alternatives()
	mask := dst.mask()
	for i := range v {
		if mask&(1<<i) == 0 {
			continue
		}
		if !state[i].complete || v[i].Grams == nil {
			return
		}
		if i != 0 && v[i].Summary == v[0].Summary && !state[i].changed {
			// An unforked decoder observed precisely the raw bytes.
			dst.shared |= 1 << i
			continue
		}
		if dst.parts[i] == nil {
			dst.parts[i] = new(httpSemanticPart)
		}
		p := dst.parts[i]
		p.x = InterpretationVector{}
		p.x.project(&v[i])
		p.grams = *v[i].Grams
		p.language, p.bytes = v[i].Summary.Languages, v[i].Profile.Bytes
		p.changes = 0
		if f := v[i].Mapping; f != nil {
			p.changes = f.Changes
		}
	}
	dst.available = true
}

func (s *httpSemanticSlot) mask() ragel.FieldSet { return 1 | 1<<s.declared | s.candidates }

func (s *httpSemanticSlot) part(i ragel.FieldEncoding) *httpSemanticPart {
	if s.shared&(1<<i) != 0 {
		return s.parts[0]
	}
	return s.parts[i]
}

func (m *HTTPSemanticRankModel) score(x *httpSemanticVector) float64 {
	var v [maxRankReplicas]float64
	var k rankKeys
	k.encode(x[:])
	for j, f := range m.forests {
		v[j] = f.score(x[:], &k)
	}
	n := len(m.forests)
	slices.Sort(v[:n])
	return v[n/2]
}

// Projection is shared with the offline out-of-fold exporter. The
// request-level forest is never an input to its own features.
func projectHTTPValues(w *HTTPRegionWorkspace, teacher *PayloadSemanticRankModel) (q HTTPSemanticRanking, peers httpSemanticPeers) {
	ranks := w.top.Finish()
	for j := range w.out {
		v := &w.out[j]
		if v.Identifier {
			q.Identifiers++
			continue
		}
		q.Values++
		s := w.semantic.slots[ranks[j].Slot]
		if !s.available {
			if s.scalar {
				q.Scalars++
			} else {
				q.Unavailable++
			}
			continue
		}
		s.project(w, v, teacher)
		peers.add(&s.vector)
		q.Scored++
	}
	return
}

func (m *HTTPSemanticRankModel) rank(w *HTTPRegionWorkspace, r *DetectionResult) HTTPSemanticRanking {
	q, peers := projectHTTPValues(w, m.payload)
	ranks := w.top.Finish()
	for j := range w.out {
		v := &w.out[j]
		if v.Identifier {
			continue
		}
		s := w.semantic.slots[ranks[j].Slot]
		if !s.available {
			continue
		}
		peers.finish(&s.vector, q.Scored, len(w.out))
		f := HTTPSemanticField{Available: true, Index: v.Index, Rank: j + 1, Location: v.Location,
			Margin: m.score(&s.vector), Declared: s.declared, Hypothesis: v.Location == LocCookie && s.declared != ragel.FieldIdentity, Candidates: s.candidates, Terminal: s.terminal}
		if !q.Best.Available || f.Margin > q.Best.Margin {
			q.Best = f
		}
		if a := r.Evidence.Field; a != nil && a.Index == v.Index && a.Rank == j+1 && a.Location == v.Location && a.Component == "value" {
			q.Bound = f
		}
	}
	return q
}
