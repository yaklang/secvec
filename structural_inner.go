package secvec

import "github.com/yaklang/minirehs/ragel"

// InnerVector describes a contained grammar and its relation to the
// enclosing track. It has its own schema so legacy and structural model
// coordinates retain their original meanings. All entries are in [0,1].
type InnerVector [32]float32

const InnerVersion = "secvec.structure.inner.v1"

func InnerFeatureNames() [32]string {
	return [32]string{
		"inner_sql", "inner_html", "inner_javascript", "inner_css", "inner_xml", "inner_json", "inner_promql", "inner_new_language",
		"inner_json_string", "inner_xml_text", "inner_code_text", "inner_code_fence", "inner_regions", "inner_matched", "inner_match_fraction", "inner_byte_fraction",
		"inner_token_fraction", "inner_relations", "inner_calls", "inner_statements", "inner_depth", "inner_escapes", "inner_ambiguous", "inner_error",
		"inner_partial", "inner_unsupported", "inner_limited", "inner_first_position", "inner_field_gain", "inner_normalized_gain", "inner_base64_gain", "inner_normalized_loss",
	}
}

// InnerTrack keeps separate counts even when several views describe
// identical bytes. Summing these would double-count the same example.
type InnerTrack struct {
	Languages, Alternatives                ragel.SyntaxLanguage
	Carriers                               uint8
	Status                                 ragel.SyntaxStatus
	Regions, Matched, Partial, Unsupported uint16
	Present                                bool
	// Excluded marks a joined Base64 track without a provable single
	// source. No language or counts from that track enter the vector.
	Excluded bool
}

// InnerEvidence locates a region in its primary track and in the scanned
// segment or field. An empty raw range denotes an unavailable mapping.
type InnerEvidence struct {
	Span           ragel.InnerSpan
	RawFrom, RawTo uint32
}

// InnerProjection retains examples on one coherent track. Its primary
// may differ from the host's, for example when only decoding exposes a
// container. Evidence[:Retained] holds the original track coordinates.
type InnerProjection struct {
	Vector   InnerVector
	Tracks   [structureTracks]InnerTrack
	Primary  StructureTrack
	Retained uint8
	Evidence [ragel.MaxInnerEvidence]InnerEvidence
	// RawXMLAttributes keeps local name/value ranges even for ordinary
	// scalar attributes. These always use the raw field coordinates,
	// independently of Primary. Enable via SyntaxOptions.XMLAttributes.
	RawXMLAttributes ragel.XMLAttributeSet
}

// Limited reports any loss of child coverage caused by the syntax
// budget, joined sources, an unclosed container or local escapes. A closed
// container with a recognizable grammar fragment can still be useful.
func (p *InnerProjection) Limited() bool {
	for i := range p.Tracks {
		t := &p.Tracks[i]
		if t.Status.Incomplete() || t.Partial != 0 || t.Excluded {
			return true
		}
	}
	return false
}

// One Base64 range may be both the structured prefix and the selected
// lexical candidate. Fold it only when the source sextets coincide and
// the closed regions have exactly mirrored evidence on both sides of
// the synthetic space. Both tests matter even for byte-identical text.
func (p *StructureProjection) foldInner(t *ragel.InnerSummary) bool {
	b := &p.Tracks[StructureBase64]
	if !p.Base64Repeated || b.Status.Incomplete() || t.Status.Incomplete() ||
		t.Regions != uint16(t.Retained) || t.Retained%2 != 0 || b.Tokens%2 != 0 {
		return false
	}
	n := t.Retained / 2
	for i := uint8(0); i < n; i++ {
		a := t.Evidence[i]
		if a.To > uint32(p.Base64Boundary) {
			return false
		}
		a.From += uint32(p.Base64Boundary) + 1
		a.To += uint32(p.Base64Boundary) + 1
		if a != t.Evidence[i+n] {
			return false
		}
	}
	t.Retained, t.Regions, t.Matched = n, uint16(n), uint16(n)
	t.Bytes, t.Tokens, t.Escapes = t.Bytes/2, t.Tokens/2, t.Escapes/2
	t.Relations, t.Calls, t.Statements = t.Relations/2, t.Calls/2, t.Statements/2
	return true
}

func (p *StructureProjection) projectInner(sc *ragel.Scratch, field *ragel.FieldSyntax, raw *ragel.InnerSummary) {
	views := [structureTracks]*ragel.InnerSummary{
		StructureRaw: raw, StructureField: sc.FieldInnerSyntax(),
		StructureNormalized: sc.InnerSyntax(ragel.TrackDecoded), StructureBase64: sc.InnerSyntax(ragel.TrackBase64),
	}
	out := &p.Inner
	out.RawXMLAttributes = raw.Attributes
	if b := views[StructureBase64]; b != nil && p.Base64Boundary != 0 {
		folded := *b
		if p.foldInner(&folded) {
			views[StructureBase64] = &folded
		} else {
			out.Tracks[StructureBase64] = InnerTrack{Present: true, Excluded: true, Status: b.Status}
			views[StructureBase64] = nil
		}
	}
	best := -1
	for i, t := range views {
		if t == nil {
			continue
		}
		out.Tracks[i] = InnerTrack{
			Languages: t.Languages, Alternatives: t.Alternatives, Status: t.Status, Present: true, Carriers: t.Carriers,
			Regions: t.Regions, Matched: t.Matched, Partial: t.Partial, Unsupported: t.Unsupported,
		}
		stage := StructureTrack(i)
		if stage == StructureField && p.FieldErrorAt >= 0 {
			continue
		}
		// Prefer a matched region over a mere candidate. In a tie
		// prefer complete coverage, then a valid explicit decoder.
		q := 0
		if t.Regions != 0 {
			q = 2
		}
		if t.Matched != 0 {
			q = 4
		}
		if !t.Status.Incomplete() && t.Partial == 0 {
			q++
		}
		if q > best || q == best && q >= 2 && stage == StructureField && t != raw {
			best, out.Primary = q, stage
		}
	}
	t := views[out.Primary]
	parent := &p.Tracks[out.Primary]
	size, tokens := parent.Processed, parent.Tokens
	if out.Primary == StructureBase64 && p.Base64Repeated {
		size, tokens = uint32(p.Base64Boundary), tokens/2
	}
	out.Retained = t.Retained
	for j, span := range t.Evidence[:t.Retained] {
		e := &out.Evidence[j]
		e.Span = span
		e.RawFrom, e.RawTo = syntaxSource(sc, field, out.Primary, span.From, span.To)
	}
	v := &out.Vector
	for i := 0; i < 7; i++ {
		v[i] = contentBit(t.Languages&(1<<i) != 0)
	}
	v[7] = contentBit(t.Languages&^parent.Languages != 0)
	for i := ragel.InnerJSONString; i <= ragel.InnerCodeFence; i++ {
		v[7+i] = contentBit(t.Carriers&(1<<i) != 0)
	}
	// Keep the CDATA distinction on the span. The aggregate coordinate
	// identifies both forms of text in an XML container.
	if t.Carriers&(1<<ragel.InnerXMLText) != 0 {
		v[9] = 1
	}
	v[12], v[13] = structureCount(t.Regions), structureCount(t.Matched)
	v[14] = structureRatio(float32(t.Matched), float32(t.Regions))
	v[15] = structureRatio(float32(t.Bytes), float32(size))
	v[16] = structureRatio(float32(t.Tokens), float32(tokens))
	v[17], v[18], v[19] = structureCount(t.Relations), structureCount(t.Calls), structureCount(t.Statements)
	v[20], v[21] = structureCount(t.Depth), structureCount(t.Escapes)
	v[22] = contentBit(t.Status&ragel.SyntaxAmbiguous != 0)
	v[23] = contentBit(t.Status&ragel.SyntaxError != 0)
	v[24] = contentBit(t.Status&ragel.SyntaxPartial != 0)
	v[25] = structureCount(t.Unsupported)
	v[26] = contentBit(t.Status.Incomplete())
	if t.Retained != 0 {
		v[27] = structureRatio(float32(t.Evidence[0].From), float32(size))
	}
	if f := views[StructureField]; f != nil && p.FieldErrorAt < 0 {
		v[28] = contentBit(f.Languages&^raw.Languages != 0)
	}
	if n := views[StructureNormalized]; n != nil {
		v[29] = contentBit(n.Languages&^raw.Languages != 0)
		if !n.Status.Incomplete() && n.Partial == 0 {
			v[31] = contentBit(raw.Languages&^n.Languages != 0)
		}
	}
	if b := views[StructureBase64]; b != nil {
		v[30] = contentBit(b.Languages&^raw.Languages != 0)
	}
}
