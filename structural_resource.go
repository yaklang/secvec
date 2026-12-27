package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

const (
	ResourceWidth   = 64
	ResourceVersion = "secvec.resource.v1"
)

// ResourceVector preserves the owner and destination distribution of
// each track separately. A scheme is a literal syntax hint, with no
// conclusion about execution, intent or the owner of a destination.
type ResourceVector [4 * ResourceWidth]float32

// ResourceFeatureNames returns the ordered coordinates of one track.
// The web category includes both HTTP prefixes and network paths.
// All role intersections are counted on the same reference.
func ResourceFeatureNames() (out [ResourceWidth]string) {
	copy(out[:], []string{
		"observed", "limited", "sample_overflow", "unfinished", "count", "ambiguous", "recovered", "authority",
		"attribute", "inline_css", "style_body", "standalone_css",
		"navigation", "base", "submission", "script", "frame", "embed", "link", "media", "background", "css_url", "css_expression",
		"empty", "relative", "fragment", "network", "http", "file", "data", "script_uri", "other_scheme", "expression",
		"seen", "completion",
	})
	for j, kind := range []string{"web", "data", "script_uri"} {
		for i, use := range []string{"navigation", "submission", "script", "frame", "embed", "link", "media", "background", "css_url"} {
			out[35+9*j+i] = use + "_" + kind
		}
	}
	out[62], out[63] = "kind_entropy", "kind_entropy_given_owner"
	return
}

func resourceEntropy(counts []uint16, n uint16) float64 {
	if n < 2 {
		return 0
	}
	var h float64
	for _, m := range counts {
		if m > 0 {
			p := float64(m) / float64(n)
			h -= p * math.Log(p)
		}
	}
	return h / math.Log(float64(len(counts)))
}

func (v *ResourceVector) observe(track StructureTrack, t *ragel.SyntaxSummary, r *ragel.ResourceRelationSet) {
	if r == nil || t == nil {
		return
	}
	b := v[int(track)*ResourceWidth:][:ResourceWidth]
	b[0], b[1] = 1, contentBit(t.Status.Incomplete())
	b[2], b[3] = contentBit(r.Count > ragel.MaxResourceSpans), contentBit(r.Seen != r.Count)
	b[33], b[34] = structureCount(r.Seen), structureRatio(float32(r.Count), float32(r.Seen))
	if r.Count == 0 {
		return
	}
	ratio := func(n uint16) float32 { return float32(n) / float32(r.Count) }
	b[4], b[5], b[6], b[7] = structureCount(r.Count), ratio(r.Ambiguous), ratio(r.Recovered), ratio(r.Authorities)
	for i, n := range r.Sites {
		b[8+i] = ratio(n)
	}
	var conditional float64
	for i, n := range r.Uses {
		if n == 0 || i == 0 {
			continue
		}
		b[11+i] = ratio(n)
		conditional += resourceEntropy(r.Bindings[i][:], n) * float64(n) / float64(r.Count)
	}
	for i, n := range r.Kinds {
		b[23+i] = ratio(n)
	}
	for j, u := range [...]ragel.ResourceUse{ragel.ResourceNavigation, ragel.ResourceSubmission, ragel.ResourceScript, ragel.ResourceFrame, ragel.ResourceEmbed, ragel.ResourceLink, ragel.ResourceMedia, ragel.ResourceBackground, ragel.ResourceCSSURL} {
		a := &r.Bindings[u]
		b[35+j] = ratio(a[ragel.ResourceHTTP] + a[ragel.ResourceNetwork])
		b[44+j] = ratio(a[ragel.ResourceData])
		b[53+j] = ratio(a[ragel.ResourceScriptURI])
	}
	b[62] = float32(resourceEntropy(r.Kinds[:], r.Count))
	b[63] = float32(conditional)
}

// ResourceProjection retains the first two complete references on
// FieldView. Unfinished counts uncommitted tags and calls, Omitted
// counts complete references beyond this projection. The distribution
// in ResourceVector includes all completed references.
type ResourceProjection struct {
	Enabled             bool
	View                StructureTrack
	Retained            uint8
	Omitted, Unfinished uint16
	Evidence            [2]ResourceEvidence
}

// ResourceEvidence maps a reference with its owning opening tag, name,
// property and call to half-open raw field or segment coordinates.
// Raw ranges are all zero if any required interval cannot be mapped.
// Empty values and inapplicable intervals have zero ranges.
type ResourceEvidence struct {
	Span                                            ragel.ResourceSpan
	RawTag, RawName, RawValue, RawProperty, RawCall [2]uint32
}

func (e *ResourceEvidence) mapSource(facts *ragel.SyntaxFacts, f *ragel.FieldSyntax, view StructureTrack) {
	x := &e.Span
	var raw [5][2]uint32
	parts := [5][2]uint32{{x.TagFrom, x.TagTo}, {x.NameFrom, x.NameTo}, {x.From, x.To}, {x.PropertyFrom, x.PropertyTo}}
	if x.CallTo != 0 {
		parts[4] = [2]uint32{x.NameFrom, x.CallTo}
	}
	for i, span := range parts {
		if span[0] == span[1] {
			continue
		}
		a, b := syntaxSource(facts, f, view, span[0], span[1])
		if a >= b {
			return
		}
		raw[i] = [2]uint32{a, b}
	}
	e.RawTag, e.RawName, e.RawValue, e.RawProperty, e.RawCall = raw[0], raw[1], raw[2], raw[3], raw[4]
}

func (p *StructureProjection) projectResources(facts *ragel.SyntaxFacts, f *ragel.FieldSyntax, tracks *[structureTracks]*ragel.SyntaxSummary, raw *ragel.ResourceRelationSet) {
	field := facts.Field.Resources.Copy()
	p.Resources.observe(StructureRaw, tracks[StructureRaw], raw)
	p.Resources.observe(StructureField, tracks[StructureField], field)
	p.Resources.observe(StructureNormalized, tracks[StructureNormalized], facts.Decoded.Resources.Copy())
	p.Resources.observe(StructureBase64, tracks[StructureBase64], facts.Base64.Resources.Copy())
	v := &p.ResourceLinks
	v.View = p.FieldView()
	r := raw
	if v.View == StructureField {
		r = field
	}
	if r == nil {
		return
	}
	v.Enabled = true
	v.Retained = uint8(min(int(r.Count), len(v.Evidence)))
	v.Omitted, v.Unfinished = r.Count-uint16(v.Retained), r.Seen-r.Count
	for i := range v.Evidence[:v.Retained] {
		e := &v.Evidence[i]
		e.Span = r.Spans[i]
		e.mapSource(facts, f, v.View)
	}
}
