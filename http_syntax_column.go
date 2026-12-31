//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A syntax result can refine the source only on its own physical
// occurrence. A declaration never lends evidence to a sibling.
func (c *httpContextState) acceptColumnSyntax(idx int, loc ParamLocation, meta *httpFieldMeta, syntax ColumnSemantics) {
	if !c.screen || !syntax.Delivery.Committed || !morphemeParameter(loc, meta) || meta.truncated || meta.conflict || meta.broken {
		return
	}
	if syntax.Delivery.Status&ragel.Overflow != 0 || syntax.Status.HasOverflow() {
		c.islandOverflow = true
		return
	}
	a := syntax.Assessment()
	if !a.Recovered || !a.Available || a.RawEnd <= a.RawStart || syntax.Delivery.Status != 0 {
		return
	}
	d := islandDecision{start: a.RawStart, end: a.RawEnd, family: a.Family, strength: a.Score, recover: true,
		contextual: a.Contextual, decoded: a.Decoded, structural: a.Structural, percentLiteral: a.PercentLiteral, typedSource: a.TypedSource, visual: a.Visual}
	// A locally bound recovery is independent of cross-field relation
	// candidates. A review cannot consume it as a different field's cue.
	meta.keepIsland(d)
	if c.islandAlert.Source == "" {
		c.islandAlert = HTTPAttribution{Source: HTTPAlertMorpheme, Index: idx, Location: loc}
	}
}
