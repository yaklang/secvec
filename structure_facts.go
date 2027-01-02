package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// StructureFacts is a borrowed result of the segment or field that
// produced the evidence. The spelling, solver and program are not
// accessible here. Capture before returning from the delivery callback
// to keep these facts after the next message.
type StructureFacts struct {
	syntax           ragel.SyntaxFacts
	readings         ragel.Interpretations
	domain           structureDomain
	lexical          *coordinateFacts
	viewInputs, grid bool
}

type structureDomain struct {
	index                                      int
	location                                   ParamLocation
	depth                                      int
	container                                  uint8
	field, pair, name, file, partial, formPlus bool
	cookieHypothesis, privateAttributes        bool
}

func (s *StructureFacts) projectWith(in *structureInput, p *StructureProjection) bool {
	if s == nil || !s.syntax.Raw.Summary.Present() {
		*p = StructureProjection{FieldErrorAt: -1}
		return false
	}
	d := &s.domain
	in.projectTracks(&s.syntax, p, d.cookieHypothesis)
	if !d.field {
		return true
	}
	if d.privateAttributes {
		p.HTMLAttributes = HTMLAttributeProjection{}
	}
	v := &p.Vector
	v[112+locationIndex(d.location)] = 1
	v[117] = contentBit(d.name)
	v[118] = contentBit(d.pair)
	v[119] = contentBit(d.file)
	if d.location == LocBody {
		v[120] = contentBit(d.container == httpForm)
		v[121] = contentBit(d.container == httpJSON)
		v[122] = contentBit(d.container == httpMultipart)
		v[123] = contentBit(d.container == httpRPC)
		v[124] = contentBit(d.container == httpOpaque)
	}
	v[125] = structureRatio(float32(d.depth), float32(d.depth+2))
	v[126] = contentBit(d.partial)
	v[127] = contentBit(d.formPlus)
	return true
}

// ProjectInto recomputes all subscribed coordinates and evidence. The
// return value records presence. Limited and FieldErrorAt describe partial
// coverage independently. A missing result clears the destination.
func (s *StructureFacts) ProjectInto(p *StructureProjection) bool {
	if p == nil {
		return false
	}
	var in structureInput
	return s.projectWith(&in, p)
}

// Lexical returns the standalone segment's model coordinates. HTTP field
// ranking uses its own role-specific projection and has no such segment.
func (s *StructureFacts) Lexical() (PVec2x, bool) {
	if s == nil || s.lexical == nil {
		return PVec2x{}, false
	}
	return s.lexical.project()
}

// Syntax returns the immutable coordinate and grammar columns. Its
// lifetime matches that of the delivery or the owning observation.
func (s *StructureFacts) Syntax() ragel.SyntaxFacts { return s.syntax }

// Interpretations returns the committed views, including failed transforms.
// It cannot activate a decoder or create a previously absent alternative.
func (s *StructureFacts) Interpretations() ragel.Interpretations { return s.readings }

// VisitInterpretations projects the available field views in encoding
// order. Missing observers do not yield an all-zero interpretation.
func (s *StructureFacts) VisitInterpretations(visit func(Interpretation)) int {
	if s == nil || visit == nil {
		return 0
	}
	var store ragel.InterpretationStorage
	var field ragel.FieldSyntax
	var summary ragel.SyntaxSummary
	mode := ragel.FieldIdentity
	if s.syntax.Mapping(&field, &summary) != nil {
		mode = field.Encoding
	}
	hypothesis := s.domain.field && s.domain.location == LocCookie && mode != ragel.FieldIdentity
	n := 0
	visitInterpretations(&store, &s.readings, mode, hypothesis, func(v Interpretation, _ *ragel.FieldGrams) {
		visit(v)
		n++
	})
	return n
}

// StructureObservation owns one reusable non-vector snapshot. Capture
// invalidates earlier Facts from this storage. After Capture, independent
// readers may project concurrently. Do not copy storage after first use.
type StructureObservation struct {
	facts   StructureFacts
	columns ragel.SyntaxStorage
	views   ragel.InterpretationSetStorage
	lexical *coordinateFacts
}

func (o *StructureObservation) Capture(f StructureFacts) bool {
	o.facts = StructureFacts{
		syntax:     o.columns.Capture(&f.syntax),
		readings:   o.views.Capture(&f.readings),
		domain:     f.domain,
		viewInputs: f.viewInputs, grid: f.grid,
	}
	if f.lexical != nil {
		if o.lexical == nil {
			o.lexical = new(coordinateFacts)
		}
		*o.lexical = *f.lexical
		o.facts.lexical = o.lexical
	}
	return o.facts.syntax.Raw.Summary.Present()
}
func (o *StructureObservation) Facts() StructureFacts { return o.facts }

// DetectPayloadWithFacts delivers all subscribed structural observations
// and independent lexical measurements once per contiguous segment.
// Offset and length are source coordinates. Only the declared grammar
// runs, even if the callback projects a result more than once.
func (m *Model) DetectPayloadWithFacts(raw []byte, options ragel.SyntaxOptions, visit func(offset, length int, facts StructureFacts)) (PayloadDetection, error) {
	if options.Languages == 0 || visit == nil {
		return PayloadDetection{Review: true, Incomplete: true}, errors.New("secvec: syntax languages and visitor required")
	}
	return m.detectPayload(raw, ContentOff, nil, nil, &payloadStructureObserver{options: options, facts: visit})
}
