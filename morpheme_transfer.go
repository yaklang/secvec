package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// The existing byte masks only admit a possible complete token. Case,
// padding, transport escapes and the decoded alphabet are checked by
// the streaming observer. Never search a document for substrings.
func transferShape(st *ragel.StreamStats) bool {
	const digits uint64 = (1<<10 - 1) << '0'
	const upper uint64 = (1<<26 - 1) << ('A' - 64)
	const lower uint64 = (1<<26 - 1) << ('a' - 64)
	const allowed = digits | 1<<'+' | 1<<'/' | 1<<'=' | 1<<'%'
	const hexLetters uint64 = (1<<6-1)<<('a'-64) | (1<<6-1)<<('A'-64)
	lo, hi := st.RawByteMask[0], st.RawByteMask[1]
	n := st.BytesTotal
	// A hex spelling of a complete base64 quantum uses eight bytes.
	// Numeric-only fields have no independent transfer evidence.
	if hexTransferSize(n, st.RawTrim.FirstByte) && st.HighBytes == 0 &&
		lo & ^digits == 0 && hi != 0 && hi & ^hexLetters == 0 {
		return true
	}
	// A literal percent cannot be part of the encoded alphabet. If the
	// complete single URL layer contains a dot or a space, neither text
	// transfer can accept it. A decoded plus can be a literal, so leave
	// plus ambiguity and nested transformations to the original reducer.
	if lo&(1<<'%') != 0 && st.HasDecoded && st.URLEncBytes != 0 && st.NestedLayers <= 1 &&
		!st.QueryPlusDecoded && st.NormByteMask[0]&(1<<'.'|1<<' ') != 0 {
		return false
	}
	if n < 8 || n > 3*morpheme.MaxTransferToken || st.HighBytes != 0 {
		return false
	}
	if (n%4 == 0 && n <= morpheme.MaxTransferToken || lo&(1<<'%') != 0) &&
		lo&^allowed == 0 && hi&^(upper|lower) == 0 && hi&upper != 0 && hi&lower != 0 {
		return true
	}
	return lo&(1<<'%') != 0 && declaredTransferShape(st)
}

// declaredTransferShape uses only length and alphabet facts from the
// stream. Percent escapes need not have the token's original case.
func declaredTransferShape(st *ragel.StreamStats) bool {
	const digits uint64 = (1<<10 - 1) << '0'
	const upper uint64 = (1<<26 - 1) << ('A' - 64)
	const lower uint64 = (1<<26 - 1) << ('a' - 64)
	const alphabet = digits | 1<<'+' | 1<<'/' | 1<<'='
	lo, n := st.RawByteMask[0], st.BytesTotal
	if st.SingleLayerURL && st.HasDecoded && st.URLEncBytes >= 3 && lo&(1<<'%') != 0 &&
		!st.QueryPlusDecoded && lo&(1<<'+') == 0 && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		st.Backslashes == 0 && st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.CommentHits == 0 &&
		st.NullBytes == 0 && st.NormLen > 0 && n-st.NormLen == 2*(st.URLEncBytes/3) &&
		st.NormByteMask != ([4]uint64{}) && st.NormByteMask[0]&(1<<'%') == 0 {
		return st.NormLen >= 8 && st.NormLen <= morpheme.MaxTransferToken && st.NormLen%4 == 0 &&
			st.NormByteMask[0]&^alphabet == 0 && st.NormByteMask[1]&^(upper|lower) == 0 &&
			st.NormByteMask[1] != 0
	}
	return false
}

// This is an admission hint only. Short scalars have no full scan
// statistics. The same complete event reducer verifies their alphabet.
func hexTransferSize(n int, first byte) bool {
	return n >= 16 && n <= morpheme.MaxTransferToken && n%8 == 0 && first >= '2' && first <= '7'
}

// This final fallback consumes the workspace. Interpretation is limited
// to a single smaller view with all further decoding disabled. Both
// transport layers own the complete original token. Only an independently
// terminated, quote-bound relation with a matching learned family may be
// reported. It can never be an HTTP blocking witness.
func (trace *familyTrace) transferDecision(w *morpheme.Workspace, end uint32) (d islandDecision) {
	if !w.ReduceTextTransfer(end) {
		return d
	}
	return trace.classifyTransfer(w, end)
}

// classifyTransfer only consumes the independently sealed narrower view.
func (trace *familyTrace) classifyTransfer(w *morpheme.Workspace, end uint32) (d islandDecision) {
	if w == nil || w.Status.IsIncomplete() || w.Status&morpheme.StatusInvalidEncoding != 0 {
		return d
	}
	if seen, _ := w.DocumentFences(); seen {
		return d
	}
	a, _, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 3 {
		return d
	}
	if a[0].Kind == morpheme.AtomStatementBoundary {
		if result := trace.dispatchDecision(w); result.recover {
			result.start, result.end, result.decoded, result.contextual = 0, end, true, true
			return result
		}
		return d
	}
	return trace.transferRelation(w, a, end)
}

func (trace *familyTrace) transferRelation(w *morpheme.Workspace, a []morpheme.Atom, end uint32) (d islandDecision) {
	if len(a) < 3 {
		return d
	}
	// Reject a detached phrase or any suffix outside the witnessed
	// expression. Only the terminal comment can have punctuation after it.
	edge := a[0]
	if (edge.IsIdentifierLike() || edge.IsNumeric()) && edge.ViewEnd == a[1].ViewStart {
		edge = a[1]
	}
	if edge.Kind != morpheme.AtomQuote {
		return d
	}
	tail := len(a) - 1
	for tail > 0 && a[tail].Op == morpheme.OpSub {
		tail--
	}
	if tail == 0 || a[tail].Kind != morpheme.AtomCommentBoundary || a[tail].Roles&morpheme.RoleSuffixOp == 0 {
		return d
	}
	for _, g := range w.EffectiveIslands() {
		if g.Binding.Terminated && g.Binding.Edge == morpheme.AtomQuote &&
			g.Binding.EdgeStart == edge.RawStart && g.Head.RawEnd == a[tail-1].RawEnd && boundNumeric(&g) {
			d.family, d.strength = trace.predictIsland(w)
			d.recover = d.strength > .5
			break
		}
	}
	if !d.recover {
		// A single exact numeric target also completes a set operand.
		// It must be owned by the projection directly before this
		// terminator, with the same quote edge and connector as a list.
		literal := tail >= 2 && a[tail-2].Roles&morpheme.RoleProjection != 0 &&
			a[tail-1].Kind == morpheme.AtomInteger && a[tail-1].Flags&morpheme.AtomFlagFiniteExact != 0
		for _, g := range w.EffectiveProjections() {
			if g.Terminated && g.Edge == morpheme.AtomQuote && g.RawStart == edge.RawStart && g.RawEnd == a[tail].RawEnd &&
				g.Connector && (g.List || g.Source || literal) && boundProjection(g) {
				d.family, d.strength = trace.predictRelation(w)
				d.recover = d.strength > .5
				break
			}
		}
	}
	if !d.recover {
		d = trace.conditionalDecision(w)
	}
	if !d.recover || d.family != ClassSQLi {
		return islandDecision{}
	}
	d.start, d.end, d.decoded, d.contextual = 0, end, true, true
	return d
}
