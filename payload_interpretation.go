package secvec

import "github.com/yaklang/minirehs/ragel"

// PayloadInterpretationOptions returns the fixed observation profile for
// the whole-value interpretation export. All six alternatives share the
// original byte budget. A new profile is returned on every call.
func PayloadInterpretationOptions() ragel.SyntaxOptions {
	return ragel.SyntaxOptions{
		Languages: ragel.SyntaxAll, InnerLanguages: ragel.SyntaxAll,
		Sequence: true, Footprint: true, SQLRelations: true,
		MarkupRelations: true, HTMLAttributes: true, JavaScriptRelations: true,
		FieldAlternatives: ragel.AllFieldEncodings,
	}
}

// The vectors only read outer grammar, relations, sequence and the
// optional occupancy grid. Inner and attribute span collections belong
// to the diagnostics interface. The raw and alternative parsers still
// see all bytes, including embedded languages and HTML attributes.
func rankInterpretationOptions(grid bool) ragel.SyntaxOptions {
	o := PayloadInterpretationOptions()
	o.InnerLanguages = 0
	o.HTMLAttributes = false
	o.Footprint = grid
	return o
}

// A model may split on any coordinate supported by its format. Inspect
// every tree at decode time, independently of the current training preset.
func usesGrid(f *httpForest, offset int) bool {
	for _, tree := range f.trees {
		for _, node := range tree {
			j := int(node.feature) - offset
			if j >= 352 && j < len(InterpretationVector{}) {
				return true
			}
		}
	}
	return false
}

// PayloadInterpretations holds one raw segment and all supported field
// readings in FieldEncoding order. It is suitable for a short, separately
// framed input. A document with multiple segments is never a single value.
type PayloadInterpretations [ragel.FieldHTMLReferences + 1]Interpretation

// Alternatives identifies whole-component hypotheses and the subset
// without a further supported decoding step. The raw input remains
// separate. Neither set asserts how an application interprets the bytes.
// A successfully decoded hypothesis may have limited syntax or source
// coverage. Check Complete on every participating view before using it.
func (p *PayloadInterpretations) Alternatives() (all, terminal ragel.FieldSet) {
	if p == nil {
		return 0, 0
	}
	var state interpretationState
	for i := range p {
		v := &p[i]
		state[i] = readingState{
			bytes: v.Track.Bytes, complete: v.Complete(), changed: v.Changes != 0,
			decoded: v.Encoding == ragel.FieldEncoding(i) && v.ErrorAt < 0 && v.Vector[45] != 0,
			percent: v.ComponentAlphabet && v.Vector[14] != 0, plus: v.Vector[15] != 0,
			utf8: v.Vector[19] != 0, text: v.TextBytes,
		}
	}
	return state.alternatives()
}

// A decoded prefix can still have incomplete grammar or source coordinates.
// Use the same selection rules for exported vectors and borrowed views.
type readingState struct {
	bytes                      uint64
	complete, decoded, changed bool
	percent, plus, utf8, text  bool
}

type interpretationState [len(PayloadInterpretations{})]readingState

func (p *interpretationState) alternatives() (all, terminal ragel.FieldSet) {
	raw, pct := &p[ragel.FieldIdentity], &p[ragel.FieldPercent]
	if !raw.complete {
		return 0, 0
	}
	if raw.percent && pct.decoded {
		all |= 1 << ragel.FieldPercent
		if raw.plus && p[ragel.FieldForm].decoded {
			all |= 1 << ragel.FieldForm
		}
		if v := p[ragel.FieldDoublePercent]; v.decoded && v.bytes < pct.bytes {
			all |= 1 << ragel.FieldDoublePercent
		}
	}
	if v := p[ragel.FieldJSONString]; v.decoded && v.changed && v.utf8 {
		all |= 1 << ragel.FieldJSONString
	}
	if v := p[ragel.FieldPercentBase64]; v.decoded && v.text && pct.bytes >= 8 {
		all |= 1 << ragel.FieldPercentBase64
	}
	if v := p[ragel.FieldHTMLReferences]; v.decoded && v.changed {
		all |= 1 << ragel.FieldHTMLReferences
	}
	terminal = all
	if all&(1<<ragel.FieldPercentBase64|1<<ragel.FieldDoublePercent) != 0 {
		terminal &^= 1 << ragel.FieldPercent
	}
	return all, terminal
}

type payloadReadings [len(PayloadInterpretations{})]ragel.FieldView

// Inspect successful decoding, coverage and the few byte predicates needed
// for selection. No grammar projection or sketch copy is needed here.
func (views *payloadReadings) inspect() (state interpretationState) {
	for i := range views {
		v := &views[i]
		t, p, f := v.Summary, v.Profile, v.Mapping
		if t == nil || p == nil || int(t.Retained) > len(t.Evidence) || p.Encoding != ragel.FieldEncoding(i) {
			continue
		}
		s := &state[i]
		s.bytes = t.Bytes
		if i == 0 {
			s.complete = f == nil && p.Complete && grammarCovered(p, t)
			s.percent = p.Frequency['%'] != 0 && componentAlphabet(p)
			s.plus = p.Frequency['+'] != 0
			continue
		}
		if f == nil || f.Summary != t || f.Encoding != p.Encoding {
			continue
		}
		s.decoded = f.ErrorAt < 0 && p.Complete
		s.complete = s.decoded && !f.MapLimited && uint64(f.Mapped) == t.Bytes && grammarCovered(p, t)
		s.changed, s.utf8 = f.Changes != 0, p.ValidUTF8
		s.text = p.Encoding == ragel.FieldPercentBase64 && s.decoded && textBytes(p)
	}
	return state
}

func (views *payloadReadings) selectViews() (all, terminal, limited ragel.FieldSet) {
	state := views.inspect()
	all, terminal = state.alternatives()
	for i := range state {
		if (i == 0 || all&(1<<i) != 0) && !state[i].complete {
			limited |= 1 << i
		}
	}
	return
}

// wholePayloadRank retains only the inputs to document-level fusion.
// No borrowed views survive the current scan.
type wholePayloadRank struct {
	wire         PVec2x
	syntax       DetectionSyntax
	semantic     *PayloadSemanticRankModel
	view         *PayloadViewRankModel
	semanticRank PayloadSemanticRanking
	viewRank     PayloadViewRanking
	missingGrams bool
}

// Keep the decoder alias graph when copying independent summaries.
// Equal contents are insufficient to share an interpretation.
type interpretationInputs [len(payloadReadings{})]ragel.InterpretationStorage

func (in *interpretationInputs) load(views *payloadReadings, src *ragel.Interpretations) {
	for i := range views {
		mode := ragel.FieldEncoding(i)
		v, _ := src.Read(mode, &in[i])
		if i != 0 && src.SharesRaw(mode) {
			v.Summary = views[0].Summary
			if v.Mapping != nil && v.Mapping.Summary != nil {
				v.Mapping.Summary = v.Summary
			}
		}
		views[i] = v
	}
}

func (w *wholePayloadRank) observe(src *ragel.Interpretations, wire *PVec2x, in *interpretationInputs) {
	w.wire = *wire
	var views payloadReadings
	in.load(&views, src)
	if w.semantic != nil {
		for i := 1; i < len(views); i++ {
			if src.Present(ragel.FieldEncoding(i)) && views[i].Grams == nil {
				w.missingGrams = true
				return
			}
		}
	}
	if t := views[0].Summary; t != nil {
		w.syntax = DetectionSyntax{Track: StructureRaw, Languages: t.Languages, Alternatives: t.Alternatives, Status: t.Status, Bytes: t.Bytes, Processed: t.Processed}
	}
	if w.semantic != nil {
		w.semantic.observe(&views, &w.semanticRank)
		w.syntax.Limited = w.semanticRank.Limited&1 != 0
	} else {
		w.view.observe(wire, &views, &w.viewRank)
		w.syntax.Limited = w.viewRank.Limited&1 != 0
	}
}

// Only the ranking path can discard impossible decodings. Diagnostics
// still expose failed and unchanged views. Raw semantics always consume
// the byte profile, but only decoded candidates use the gram bank.
func (f segmentFlags) rankOptions(o ragel.SyntaxOptions, n int) ragel.SyntaxOptions {
	o.FieldAlternatives &= f.wholeReadings(n)
	o.FieldProfile = true
	if o.FieldAlternatives == 0 {
		o.FieldGrams = false
	}
	return o
}

// Bound the candidates before allocating or advancing their observers.
// This is only a necessary condition for each whole-value interpretation.
// The normal decoder, completeness checks and terminal selection still
// run for every surviving possibility.
func (f segmentFlags) wholeReadings(n int) ragel.FieldSet {
	if f&segmentInspected == 0 {
		return ragel.AllFieldEncodings
	}
	var modes ragel.FieldSet
	if f&segmentPercent != 0 && f&segmentOtherComponent == 0 {
		modes |= 1<<ragel.FieldPercent | 1<<ragel.FieldDoublePercent
		if f&segmentPlus != 0 {
			modes |= 1 << ragel.FieldForm
		}
	}
	if f&segmentReference != 0 {
		modes |= 1 << ragel.FieldHTMLReferences
	}
	if f&segmentEscape != 0 {
		modes |= 1 << ragel.FieldJSONString
	}
	// This view uses standard, padded Base64 after one percent layer.
	// That layer cannot grow the input. Its byte count is also part
	// of the final qualification, even if it made no substitutions.
	if n >= 8 && f&segmentOtherBase64 == 0 && (n%4 == 0 || f&segmentPercent != 0) {
		modes |= 1<<ragel.FieldPercentBase64 | 1<<ragel.FieldPercent
	}
	return modes
}

// PayloadRankInterpretationOptions selects the syntax facts used for ranking.
// Set grid when the rank model uses grid coordinates.
func PayloadRankInterpretationOptions(grid bool) ragel.SyntaxOptions {
	return rankInterpretationOptions(grid)
}

// PayloadReadings groups field views by encoding. All views must be from the
// same finished field and remain borrowed until its syntax state is reused.
type PayloadReadings [len(PayloadInterpretations{})]ragel.FieldView

// Selection reports viable readings, terminal choices and incomplete views.
// Missing raw coverage counts as limited even if no other view was produced.
func (r *PayloadReadings) Selection() (all, terminal, limited ragel.FieldSet) {
	if r == nil {
		return 0, 0, 1
	}
	return (*payloadReadings)(r).selectViews()
}
