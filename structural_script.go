package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// ScriptVector stores two independent interpretations for each of the
// four StructureTracks. First comes the primary script grammar, including
// embedded code. The second half holds a standalone alternative only
// when the same token stream admits one. Absent blocks are entirely zero.
// These coordinates describe syntax, not execution or intent.
type ScriptVector [4 * ScriptWidth]float32

const (
	ScriptVersion   = "secvec.script.v1"
	ScriptViewWidth = 40
	ScriptWidth     = 2 * ScriptViewWidth
)

// ScriptFeatureNames describes one interpretation. Counts use the same
// monotone compression as other structural counts. Fractions, normalized
// distances and entropies are in [0,1]. Role counts include partial lists
// and probable declarations, which have separate indicators. first_open
// and last_open bound the opening tokens as a half-open interval.
// open_distance averages all pairs of end positions. open_gap_sd uses
// adjacent end positions only.
func ScriptFeatureNames() [ScriptViewWidth]string {
	return [ScriptViewWidth]string{
		"observed", "limited", "complete", "partial", "error", "ambiguous", "sample_limited",
		"lists", "closed", "headers", "constructors", "member", "index", "chained", "nested",
		"embedded", "attribute", "recoveries", "patterns", "arguments", "max_arguments",
		"strings", "containers", "invoked", "functions", "expressions", "names", "properties",
		"primitives", "pattern_arguments", "string_first", "invoked_first", "kind_change",
		"argument_entropy", "first_entropy", "target_entropy", "first_open", "last_open",
		"open_distance", "open_gap_sd",
	}
}

func scriptEntropy(hist *[ragel.ScriptValueKinds]uint16, n uint16) float32 {
	if n < 2 {
		return 0
	}
	var sum float64
	for _, k := range hist {
		if k == 0 {
			continue
		}
		p := float64(k) / float64(n)
		sum -= p * math.Log2(p)
	}
	return float32(sum / math.Log2(float64(len(hist))))
}

func scriptView(v []float32, t *ragel.SyntaxSummary, s ragel.SyntaxStatus, r *ragel.JavaScriptRelationSet) {
	if r == nil {
		return
	}
	v[0], v[1] = 1, contentBit(t.Status.Incomplete() || s.Incomplete())
	v[2], v[3] = contentBit(s&ragel.SyntaxComplete != 0), contentBit(s&ragel.SyntaxPartial != 0)
	v[4], v[5] = contentBit(s&ragel.SyntaxError != 0), contentBit(s&ragel.SyntaxAmbiguous != 0)
	v[6] = contentBit(r.Count > ragel.MaxJavaScriptInvocations || r.Retained < r.Arguments)
	lists := func(n uint16) float32 { return structureRatio(float32(n), float32(r.Count)) }
	v[7], v[8], v[9], v[10] = structureCount(r.Count), lists(r.Complete), lists(r.Headers), lists(r.Constructors)
	v[11], v[12], v[13], v[14] = lists(r.Members), lists(r.Computed), lists(r.Chained), lists(r.Nested)
	v[15], v[16], v[17], v[18] = lists(r.Embedded), lists(r.AttributeCalls), structureCount(r.Recovered), structureCount(r.Patterns)
	v[19], v[20] = structureCount(r.Arguments), structureCount(r.MaxArguments)
	args := func(n uint16) float32 { return structureRatio(float32(n), float32(r.Arguments)) }
	v[21], v[22], v[23], v[24] = args(r.Strings), args(r.Containers), args(r.Invoked), args(r.Functions)
	h := &r.Kinds
	v[25], v[26] = args(h[ragel.ScriptExpression]), args(h[ragel.ScriptName])
	v[27], v[28] = args(h[ragel.ScriptMember]+h[ragel.ScriptIndex]), args(h[ragel.ScriptLiteral]+h[ragel.ScriptNumber])
	v[29] = args(h[ragel.ScriptRegExp])
	f := &r.FirstKinds
	var first uint16
	for _, n := range f {
		first += n
	}
	v[30] = structureRatio(float32(f[ragel.ScriptString]+f[ragel.ScriptTemplate]), float32(first))
	v[31] = structureRatio(float32(f[ragel.ScriptCall]+f[ragel.ScriptConstructor]), float32(first))
	v[32] = structureRatio(float32(r.KindChanges), float32(r.Adjacent))
	v[33], v[34], v[35] = scriptEntropy(h, r.Arguments), scriptEntropy(f, first), scriptEntropy(&r.Targets, r.Count)
	size := float32(t.Processed)
	v[36], v[37] = structureRatio(float32(r.Openings.First), size), structureRatio(float32(r.Openings.Last), size)
	v[38], v[39] = structureDistance(&r.Openings, size)
}

func (m *ScriptVector) observe(track StructureTrack, t *ragel.SyntaxSummary, r *ragel.JavaScriptRelationSet, alt ragel.StandaloneJavaScript) {
	v := m[int(track)*ScriptWidth:][:ScriptWidth]
	scriptBlock(v, t, r, alt)
}

func scriptBlock(v []float32, t *ragel.SyntaxSummary, r *ragel.JavaScriptRelationSet, alt ragel.StandaloneJavaScript) {
	if t == nil || r == nil {
		return
	}
	scriptView(v[:ScriptViewWidth], t, t.JavaScript.Status, r)
	scriptView(v[ScriptViewWidth:], t, alt.Status, alt.Relations)
}

func (m *ScriptVector) project(sc *ragel.Scratch, tracks *[structureTracks]*ragel.SyntaxSummary, raw *ragel.JavaScriptRelationSet) {
	m.observe(StructureRaw, tracks[StructureRaw], raw, sc.StandaloneJavaScript(ragel.TrackRaw))
	m.observe(StructureField, tracks[StructureField], sc.FieldJavaScriptRelations(), sc.FieldStandaloneJavaScript())
	m.observe(StructureNormalized, tracks[StructureNormalized], sc.JavaScriptRelations(ragel.TrackDecoded), sc.StandaloneJavaScript(ragel.TrackDecoded))
	m.observe(StructureBase64, tracks[StructureBase64], sc.JavaScriptRelations(ragel.TrackBase64), sc.StandaloneJavaScript(ragel.TrackBase64))
}
