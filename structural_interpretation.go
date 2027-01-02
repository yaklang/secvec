package secvec

import (
	"errors"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// InterpretationVector describes a single byte stream. Identity and
// decoded views have the same schema. No coordinate selects a winning
// decoder or combines observations from different streams.
//
// The first 96 coordinates have the FieldVector schema. Next come 80
// grammar features, 16 punctuation densities, markup, SQL, two script
// blocks and a 32-coordinate occupancy grid. As in FieldVector, the
// transition spectrum and byte sketch are signed.
type InterpretationVector [384]float32

const InterpretationVersion = "secvec.interpretation.v1"

const interpretationSymbols = ".:,;=-_&|!?@#$<>"

// InterpretationFeatureNames returns a detached ordered schema.
func InterpretationFeatureNames() (out [len(InterpretationVector{})]string) {
	fill := func(start int, prefix string, names []string) {
		for j, name := range names {
			out[start+j] = prefix + name
		}
	}
	f, g := FieldFeatureNames(), StructuralFeatureNames()
	fill(0, "field_", f[:])
	fill(96, "grammar_", g[16:96])
	fill(176, "byte_", []string{
		"dot", "colon", "comma", "semicolon", "equal", "minus", "underscore", "ampersand",
		"pipe", "bang", "question", "at", "hash", "dollar", "less", "greater",
	})
	m, q, j := MarkupFeatureNames(), SQLRoleFeatureNames(), ScriptFeatureNames()
	fill(192, "markup_", m[:])
	fill(228, "sql_", q[:])
	fill(272, "script_", j[:])
	fill(312, "standalone_", j[:])
	p := FootprintFeatureNames()
	for k, name := range p[:32] {
		out[352+k] = "grid_" + strings.TrimPrefix(name, "raw_")
	}
	return
}

// Interpretation is a detached observation of one raw or decoded field.
// Raw means the segment or HTTP field submitted to the scanner. Evidence
// offsets are relative to that input, after any HTTP framing operations.
// A Hypothesis is an optional interpretation without a declared contract.
// ErrorAt is -1 in the absence of a decoder error. Mapped is the length
// of the prefix with known source coordinates in the interpreted stream.
// Changes counts source substitutions before any Base64 step.
type Interpretation struct {
	Encoding        ragel.FieldEncoding
	Hypothesis      bool
	ErrorAt         int
	Changes, Mapped uint32
	MapLimited      bool
	// ComponentAlphabet permits ASCII letters, digits, unreserved
	// punctuation and the two escape markers '%' and '+'. TextBytes
	// requires valid UTF-8 without C0 controls except TAB, CR and LF.
	// Both properties concern the observed prefix only.
	ComponentAlphabet, TextBytes bool
	Track                        TrackStructure
	Vector                       InterpretationVector
}

// Complete describes byte, syntax budget and source-map coverage of this
// view only. It does not establish syntactic validity, completeness of
// the enclosing document or availability of every optional observer.
func (v *Interpretation) Complete() bool {
	return v != nil && v.Track.Present && v.ErrorAt < 0 && !v.MapLimited &&
		uint64(v.Mapped) == v.Track.Bytes && (*FieldVector)(v.Vector[:96]).Complete()
}

// ProjectInterpretation takes a snapshot of a completed minirehs FieldView
// with FieldProfile enabled. Non-identity values are treated as hypotheses
// here. The Payload and HTTP visitors supply the framing information.
func ProjectInterpretation(view ragel.FieldView) (v Interpretation, ok bool) {
	t, p, f := view.Summary, view.Profile, view.Mapping
	if t == nil || p == nil || int(t.Retained) > len(t.Evidence) {
		return v, false
	}
	if f == nil {
		if p.Encoding != ragel.FieldIdentity {
			return v, false
		}
		v.ErrorAt, v.Mapped = -1, p.Bytes
	} else {
		if f.Summary != t || p.Encoding != f.Encoding || f.Encoding == ragel.FieldIdentity {
			return v, false
		}
		v.Encoding, v.Hypothesis = f.Encoding, true
		v.ErrorAt, v.Changes, v.Mapped, v.MapLimited = f.ErrorAt, f.Changes, f.Mapped, f.MapLimited
	}
	v.Track.observe(t)
	v.ComponentAlphabet, v.TextBytes = componentAlphabet(p), textBytes(p)
	for i, event := range t.Evidence[:t.Retained] {
		a := &v.Track.Evidence[i]
		a.Event = event
		if f != nil {
			a.RawFrom, a.RawTo, _ = f.RawRange(event.From, event.To)
		} else if event.From < event.To && event.To <= p.Bytes {
			a.RawFrom, a.RawTo = event.From, event.To
		}
	}
	v.Vector.project(&view)
	return v, true
}

func componentAlphabet(p *ragel.FieldProfile) bool {
	for i := range p.Frequency {
		b := byte(i)
		if p.Frequency[i] != 0 && (b|32)-'a' >= 26 && b-'0' >= 10 && b != '_' && b != '.' && b != '-' && b != '~' && b != '%' && b != '+' {
			return false
		}
	}
	return true
}

func textBytes(p *ragel.FieldProfile) bool {
	if !p.ValidUTF8 {
		return false
	}
	for i := 0; i < 32; i++ {
		if p.Frequency[i] != 0 && i != '\t' && i != '\r' && i != '\n' {
			return false
		}
	}
	return true
}

// project writes a zeroed vector directly in the consumer's feature space.
// Evidence ranges and detached track metadata are only needed by exporters.
func (x *InterpretationVector) project(view *ragel.FieldView) {
	x.projectSelected(view, projectAll)
}

func (x *InterpretationVector) projectSelected(view *ragel.FieldView, plan interpretationPlan) {
	x.projectGroups(view, plan|projectDirect)
}

func (x *InterpretationVector) projectGroups(view *ragel.FieldView, plan interpretationPlan) {
	t, p := view.Summary, view.Profile
	if plan&projectHistogram != 0 {
		(*FieldVector)(x[:96]).projectProfile(p, t, view.Sequence)
	} else {
		if plan&projectDirect != 0 {
			x[19] = contentBit(p.ValidUTF8)
			x[44], x[45], x[46] = 1, contentBit(p.Complete), contentBit(grammarCovered(p, t))
			for i, b := range [...]byte{'/', '\\', '%', '+'} {
				x[12+i] = structureRatio(float32(p.Frequency[b]), float32(p.Bytes))
			}
			copy(x[32:44], p.Sketch[:])
		}
		if plan&projectSequence != 0 && view.Sequence != nil {
			x[47] = 1
			sequenceBlock(x[48:80], t, view.Sequence)
		}
		if plan&projectGrammarPrefix != 0 {
			grammarPrefix(x[80:96], t)
		}
	}
	if plan&projectGrammarBody != 0 {
		grammarBody((*[96]float32)(x[80:176]), t)
	}
	if plan&projectSymbols != 0 {
		for i := range interpretationSymbols {
			x[176+i] = structureRatio(float32(p.Frequency[interpretationSymbols[i]]), float32(p.Bytes))
		}
	}
	if plan&projectMarkup != 0 {
		markupBlock(x[192:228], t, view.MarkupRelations)
	}
	if plan&projectSQL != 0 {
		sqlRoleBlock(x[228:272], t, view.SQLRelations)
	}
	if plan&projectScript != 0 {
		scriptBlock(x[272:352], t, view.JavaScriptRelations, view.StandaloneJavaScript)
	}
	if plan&projectGrid != 0 {
		footprintBlock(x[352:], view.Footprint)
	}
}

func visitInterpretations(storage *ragel.InterpretationStorage, facts *ragel.Interpretations, declared ragel.FieldEncoding, hypothesis bool, visit func(Interpretation, *ragel.FieldGrams)) {
	for mode := ragel.FieldIdentity; mode <= ragel.FieldHTMLReferences; mode++ {
		view, ok := facts.Read(mode, storage)
		if !ok {
			continue
		}
		if v, ok := ProjectInterpretation(view); ok {
			if mode == declared && !hypothesis {
				v.Hypothesis = false
			}
			visit(v, view.Grams)
		}
	}
}

// PayloadInterpretation links a field interpretation to its segment in
// the original input. Lexical is always the original segment embedding.
// It is shared by every interpretation of that segment.
type PayloadInterpretation struct {
	Offset, Length int
	Lexical        PVec2x
	Interpretation
}

// DetectPayloadWithInterpretations observes the raw, declared and requested
// alternative views of each disjoint segment during the original scan.
// It enables FieldProfile and leaves the detection unchanged. The visitor
// receives raw first, followed by one value per requested encoding in
// FieldEncoding order, including failed and partial decodes. Do not infer
// a document-wide encoding from a transformed segment.
func (m *Model) DetectPayloadWithInterpretations(raw []byte, o ragel.SyntaxOptions, visit func(PayloadInterpretation)) (PayloadDetection, error) {
	if o.Languages == 0 || visit == nil {
		return PayloadDetection{Review: true, Incomplete: true}, errors.New("secvec: syntax languages and interpretation visitor required")
	}
	o.FieldProfile = true
	if o.Field != ragel.FieldIdentity {
		// Also retain the identity profile when the declared view is
		// the only decoder. minirehs deduplicates the declared bit.
		o.FieldAlternatives |= 1 << o.Field
	}
	return m.detectPayload(raw, ContentOff, nil, nil, &payloadStructureObserver{
		options:         o,
		interpretations: func(v PayloadInterpretation, _ *ragel.FieldGrams) { visit(v) },
	})
}

// DetectPayloadWithGrams collects the fixed whole-value interpretations
// and one detached presence sketch per interpretation in the same scan.
// A sketch always covers the bytes of its own view, including a partial
// prefix on a decoder error. Check Complete before scoring. The sketches
// can disclose content and should receive the same protection as raw.
func (m *Model) DetectPayloadWithGrams(raw []byte, visit func(PayloadInterpretation, ragel.FieldGrams)) (PayloadDetection, error) {
	if visit == nil {
		return PayloadDetection{Review: true, Incomplete: true}, errors.New("secvec: gram visitor required")
	}
	o := PayloadInterpretationOptions()
	o.FieldGrams = true
	missing := false
	r, err := m.detectPayload(raw, ContentOff, nil, nil, &payloadStructureObserver{
		options: o,
		interpretations: func(v PayloadInterpretation, grams *ragel.FieldGrams) {
			if grams == nil {
				missing = true
				return
			}
			visit(v, *grams)
		},
	})
	if missing && err == nil {
		return PayloadDetection{Review: true, Incomplete: true}, errors.New("secvec: missing field gram observation")
	}
	return r, err
}
