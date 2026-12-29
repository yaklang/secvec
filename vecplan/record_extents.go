package vecplan

import "github.com/yaklang/minirehs/ragel"

func countedClass() *ragel.LengthWord {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const alnum = letters + "0123456789"
	values, err := ragel.CompileASCIIClassifier([]string{"(?i:stdclass|datetime(?:immutable|zone)?)"}, 64)
	if err != nil {
		panic(err)
	}
	return &ragel.LengthWord{
		Body:    &ragel.LengthSequence{Begin: ":{", Item: "s:", Open: ":\"", Close: "\";", Digits: 6, End: '}', SkipOther: true, ShareOpaqueEnd: true},
		Labels:  values,
		Trigger: 1 << conPHP, Width: 2, Digits: 5, Min: 2, Max: 256, Plus: true,
		Boundary: ragel.BuildByteSetMask(alnum),
		Start:    ragel.BuildByteSetMask(letters + "_\\"),
		Continue: ragel.BuildByteSetMask(alnum + "_\\"),
		Open:     ":\"", Close: "\":",
	}
}

// Archive uses three different scopes. The footer has an exact case
// requirement. Its validated numeric prefix must precede the marker at EOF.
func (c ContainerFacts) Archive(a ragel.FlowActions, tr ragel.TrackKind, literals ragel.LiteralProjection, markers *ragel.LiteralBoundsPlan) (bool, bool) {
	f, ok := a.Language(tr, spellingSource)
	if !ok {
		return false, false
	}
	n := f.Bytes
	footer := n >= 32 && f.FinalForms&formTrailer != 0
	if !footer && (!c.Compiler() || f.Counted.FirstEnd == 0) {
		return false, true
	}
	if footer && f.Counted.InSuffix(max(0, n-8192)) {
		return true, true
	}
	bounds, ok := literals.Bounds(markers)
	if !ok {
		return false, false
	}
	if footer && bounds[1].InSuffix(max(0, n-8192)) {
		return true, true
	}
	return bounds[0].InPrefix(16384) && f.Counted.InPrefix(32768) ||
		n > 16384 && bounds[0].InSuffix(n-16384) && f.Counted.InSuffix(n-16384), true
}
