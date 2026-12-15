package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// MarkupVector contains four independent blocks in StructureTrack order.
// Each summarizes the entire observed prefix, including elements that
// exceeded the evidence capacity. Empty or unobserved blocks are zero
// except for availability, language and limit flags. Use the containing
// projection for decoding status and the trust of the field view.
// Neither closure nor nesting establishes the safety of markup.
type MarkupVector [4 * MarkupWidth]float32

const (
	MarkupVersion = "secvec.markup.v1"
	MarkupWidth   = 36
)

// MarkupFeatureNames returns the schema for one track. All values lie
// in [0,1]. Distance moments use the bytes processed by that track.
func MarkupFeatureNames() [MarkupWidth]string {
	return [MarkupWidth]string{
		"observed", "limited", "html", "xml",
		"elements", "closed", "empty", "recovered", "opaque", "roots", "grandchildren",
		"parents", "max_children", "siblings", "same_tag_siblings", "mixed",
		"text_owners", "text_runs", "text_bytes", "raw_bodies", "raw_bytes", "data_script",
		"values", "handlers", "styles", "resources", "script_uri", "attribute_calls", "body_calls",
		"parent_adjacent", "parent_distance", "parent_sd", "sibling_adjacent", "sibling_distance", "sibling_sd", "depth",
	}
}

func markupDistance(v []float32, d *ragel.MarkupDistance, n uint32) {
	if d.Count == 0 {
		return
	}
	c := float64(d.Count)
	mean := float64(d.Sum) / c
	variance := max(0, float64(d.Squares)/c-mean*mean)
	v[0] = float32(d.Adjacent) / float32(d.Count)
	v[1] = structureRatio(float32(mean), float32(n))
	v[2] = structureRatio(float32(math.Sqrt(variance)), float32(n))
}

func (m *MarkupVector) observe(track StructureTrack, t *ragel.SyntaxSummary, r *ragel.MarkupRelationSet) {
	v := m[int(track)*MarkupWidth:][:MarkupWidth]
	markupBlock(v, t, r)
}

func markupBlock(v []float32, t *ragel.SyntaxSummary, r *ragel.MarkupRelationSet) {
	if t == nil || r == nil {
		return
	}
	v[0], v[1] = 1, contentBit(t.Status.Incomplete())
	v[2], v[3] = contentBit(t.Markup.Language == ragel.SyntaxHTML), contentBit(t.Markup.Language == ragel.SyntaxXML)
	if r.Count == 0 {
		return
	}
	v[4] = structureCount(r.Count)
	fraction := func(n uint16) float32 { return structureRatio(float32(n), float32(r.Count)) }
	v[5], v[6], v[7], v[8] = fraction(r.Complete), fraction(r.Empty), fraction(r.Recovered), fraction(r.Ambiguous)
	v[9], v[10], v[11] = fraction(r.Roots), fraction(r.Grandchildren), fraction(r.WithChildren)
	v[12], v[13] = structureCount(r.MaxChildren), fraction(r.Sibling.Count)
	v[14], v[15] = structureRatio(float32(r.RepeatedSiblings), float32(r.Sibling.Count)), fraction(r.Mixed)
	v[16], v[17], v[18] = fraction(r.WithText), structureCount(r.TextRuns), structureRatio(float32(r.TextBytes), float32(t.Processed))
	v[19], v[20], v[21] = fraction(r.RawBodies), structureRatio(float32(r.RawBytes), float32(t.Processed)), fraction(r.DataScripts)
	v[22], v[23], v[24] = fraction(r.WithValues), fraction(r.WithHandlers), fraction(r.WithStyle)
	v[25], v[26] = fraction(r.WithResource), fraction(r.WithScriptURI)
	v[27], v[28] = fraction(r.WithAttributeCalls), fraction(r.WithBodyCalls)
	markupDistance(v[29:32], &r.Parent, t.Processed)
	markupDistance(v[32:35], &r.Sibling, t.Processed)
	v[35] = structureCount(t.Markup.Depth)
}

func (m *MarkupVector) project(sc *ragel.Scratch, tracks *[structureTracks]*ragel.SyntaxSummary, raw *ragel.MarkupRelationSet) {
	m.observe(StructureRaw, tracks[StructureRaw], raw)
	m.observe(StructureField, tracks[StructureField], sc.FieldMarkupRelations())
	m.observe(StructureNormalized, tracks[StructureNormalized], sc.MarkupRelations(ragel.TrackDecoded))
	m.observe(StructureBase64, tracks[StructureBase64], sc.MarkupRelations(ragel.TrackBase64))
}
