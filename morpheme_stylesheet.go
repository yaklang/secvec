package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Only request a layout on a possible qualified document. The punctuation
// survey is a cost gate and contributes no evidence to the decision.
func qualifiedMarkupShape(st *ragel.StreamStats) bool {
	const need = 1<<'<' | 1<<'>' | 1<<'=' | 1<<':' | 1<<'/'
	track := func(trim ragel.TrackTrimStats, mask uint64) bool {
		return trim.FirstByte == '<' && trim.LastByte == '>' && mask&need == need && mask&(1<<'"'|1<<'\'') != 0
	}
	return st.BytesTotal <= 3*morpheme.MaxLayoutBytes && !st.HasFences &&
		(track(st.RawTrim, st.RawByteMask[0]) || st.HasDecoded && track(st.NormTrim, st.NormByteMask[0]))
}

// Require a closed, single-namespace stylesheet containing only top-level
// resource declarations. Whether the receiver actually evaluates the
// document is unknown. The observation can never authorize a block.
func stylesheetReference(w *morpheme.Workspace) islandDecision {
	r := w.CompleteLayout()
	tree := r.QualifiedTree(0)
	nodes := tree.Nodes()
	p, name := tree.Name(0)
	if len(nodes) < 2 || p < 0 || r.Is(p, "xml") || r.Is(p, "xmlns") || !(r.Is(name, "stylesheet") || r.Is(name, "transform")) || nodes[0].Attributes() != 2 {
		return islandDecision{}
	}
	bound, version := false, false
	for j := 0; j < nodes[0].Attributes(); j++ {
		k, v := nodes[0].Attribute(j)
		switch {
		case v-k == 4 && r.Is(k, "xmlns") && r.SameWord(k+2, p):
			bound = string(r.QuotedToken(v)) == "http://www.w3.org/1999/XSL/Transform"
		case v-k == 2 && r.Is(k, "version"):
			switch string(r.QuotedToken(v)) {
			case "1.0", "2.0", "3.0":
				version = true
			}
		}
	}
	if !bound || !version {
		return islandDecision{}
	}
	included := false
	for i := 1; i < len(nodes); i++ {
		q, local := tree.Name(i)
		if nodes[i].Parent != 0 || !r.SameWord(p, q) || nodes[i].Attributes() != 1 {
			return islandDecision{}
		}
		if r.Is(local, "include") {
			included = true
		} else if included || !r.Is(local, "import") {
			return islandDecision{}
		}
		key, val := nodes[i].Attribute(0)
		if val-key != 2 || !r.Is(key, "href") || !remoteFile(r.QuotedToken(val)) {
			return islandDecision{}
		}
	}
	lo, hi, view := r.TermSpan(0, r.Len())
	return islandDecision{family: ClassXXE, start: lo, end: hi, decoded: view != morpheme.ViewRaw, contextual: true, structural: true, recover: true}
}
