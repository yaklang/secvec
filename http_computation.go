//go:build minirehs_regions

package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// A computed list is narrower than a read query. Every item must call
// a known data operation on at least one direct column. The SQL parser
// must independently link every call to the same named source.
var computationNames = func() ragel.TokenClasses {
	d, err := ragel.NewTokenClasses(map[string]byte{
		"avg": 1, "count": 1, "sum": 1, "min": 1, "max": 1, "median": 1, "stddev": 1, "variance": 1, "corr": 1,
		"round": 1, "trunc": 1, "ceil": 1, "ceiling": 1, "floor": 1, "sign": 1, "abs": 1, "mod": 1, "sqrt": 1, "power": 1, "pow": 1,
		"sin": 1, "cos": 1, "tan": 1, "asin": 1, "acos": 1, "atan": 1, "degrees": 1, "radians": 1,
		"coalesce": 1, "nullif": 1, "least": 1, "greatest": 1,
		"length": 1, "upper": 1, "lower": 1, "trim": 1, "ltrim": 1, "rtrim": 1,
		"year": 1, "month": 1, "day": 1, "hour": 1, "minute": 1, "second": 1,
	})
	if err != nil {
		panic(err)
	}
	return d
}()

const (
	computeFunction byte = iota + 1
	computeOpen
	computeArgument
	computeDelimiter
	computeAlias
	computeName
	computeNext
	computeSource
	computeEnd
	computeTerminated
)

const computationShift = 16

// Only an initial SELECT activates these states. A zero state after
// the first item is terminal. In particular, quotes, wildcards, extra
// clauses and qualified functions cannot restart the recognizer.
func computationStep(state, c byte, t ragel.SyntaxToken, gap bool) byte {
	ident := (c == argName || c == argDrive) && t.ASCIIName() && t.End()-t.Start() <= 63
	switch state {
	case computeFunction:
		if computationNames.Class(t) != 0 {
			return computeOpen
		}
	case computeOpen:
		if !gap && c == '(' {
			return computeArgument
		}
	case computeArgument:
		if ident || c == argNumber {
			return computeDelimiter
		}
	case computeDelimiter:
		if c == ',' {
			return computeArgument
		}
		if c == ')' {
			return computeAlias
		}
	case computeAlias, computeNext:
		if c == ',' {
			return computeFunction
		}
		if gap && c == argFrom {
			return computeSource
		}
		if state == computeAlias && gap && c == argAs {
			return computeName
		}
	case computeName:
		if gap && ident {
			return computeNext
		}
	case computeSource:
		if gap && ident {
			return computeEnd
		}
	case computeEnd:
		if c == ';' {
			return computeTerminated
		}
	}
	return 0
}

func (w *HTTPRegionWorkspace) computedList(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, v *PVec2x) bool {
	if m.argument != ragel.SyntaxSQL || m.component != httpValueOnly || m.identifier || m.filename || m.broken || m.truncated || m.conflict || m.noTrack || m.overflow || m.residual || m.invalidEscapes != 0 || v[Dim2xMultiPrimConfirm] == 0 {
		return false
	}
	e := w.engine
	const hints = timeHints | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimTautology-24)
	st := &sc.Stats
	if st.BytesTotal != len(f.value) || st.HasFences || !simpleHTTPText(st) || !singleFamily(v[:], hints) ||
		!sc.HasFlag(e.flags.standaloneSQL) || sc.HasFlag(e.flags.hardSQLCore) || sc.HasFlag(e.flags.hardSQLConfirm) || sc.HasFlag(e.flags.doubleDash) {
		return false
	}
	s, a := fieldArgument(sc, f, m)
	if a == nil || a.at(0) != argSelect || !a.gap(1) || a[argFacts]&argControl != 0 ||
		s.Status.Incomplete() || s.Tabs != 0 || a[argEnd] != s.Bytes || st.HasDecoded && int(s.Processed) != st.NormLen {
		return false
	}
	state := byte(a[argFacts] >> computationShift)
	if state != computeEnd && state != computeTerminated {
		return false
	}
	q := &s.SQL
	if q.Status != ragel.SyntaxComplete || q.Statements != 1 || q.LinkedClauses != 1 || q.Bindings.Sources != 1 ||
		q.Depth != 1 || q.Calls == 0 || q.Flow.SourcedComputations != q.Calls || q.Calls != q.Groups ||
		q.Comments != 0 || q.Operators != 0 || q.Recoveries != 0 || q.Bindings.ContextCalls != 0 || q.Bindings.SystemVariables != 0 {
		return false
	}
	// A partial SELECT and a partial time probe may both originate at
	// the same keyword. A completed chain on either track vetoes the
	// interpretation, as does any independent partial chain.
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		words := sc.TrackActiveChainWords(tr)
		for _, id := range [...]ragel.ChainID{e.ids.sqlSelectFrom, e.ids.sqlTimeBlind} {
			if sc.TrackChainHits(tr, id) != 0 {
				return false
			}
			words[id/64] &^= 1 << (id % 64)
		}
		if words != [ragel.DirtyChainWords]uint64{} {
			return false
		}
	}
	return true
}

func (w *HTTPRegionWorkspace) computedListOutput(f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, v *PVec2x) bool {
	if m.argument != ragel.SyntaxSQL || m.component != httpValueOnly || m.identifier || m.filename || m.broken || m.truncated || m.conflict || m.noTrack || m.overflow || m.residual || m.invalidEscapes != 0 || v[Dim2xMultiPrimConfirm] == 0 {
		return false
	}
	e := w.engine
	const hints = timeHints | 1<<(DimPrimSQLDML-24) | 1<<(DimPrimTautology-24)
	if out.Width() != len(f.value) || st.BytesTotal != len(f.value) || st.HasFences || !simpleHTTPText(st) || !singleFamily(v[:], hints) ||
		!acts.AnyFlag(e.flags.standaloneSQL) || acts.AnyFlag(e.flags.hardSQLCore) || acts.AnyFlag(e.flags.hardSQLConfirm) || acts.AnyFlag(e.flags.doubleDash) {
		return false
	}
	enc := argumentEncoding(f.loc, m)
	var obs ragel.ReductionFacts
	if enc == ragel.FieldIdentity {
		obs = acts.Reduction(ragel.TrackRaw)
	} else {
		obs = acts.FieldReduction()
		cov := obs.Coverage()
		if !cov.Mapped || cov.Encoding != enc || cov.Limited || cov.Runs > ragel.MaxSyntaxEdits ||
			cov.ErrorAt != -1 || cov.From != 0 || int(cov.To) != len(f.value) {
			return false
		}
		var tmp ragel.SyntaxSummary
		if obs.Summary.Read(&tmp) == nil {
			return false
		}
		if f.loc == LocCookie && (cov.Changes == 0 || int(cov.Changes) != int(st.Freq['%']) || int(tmp.Processed)+2*int(cov.Changes) != len(f.value)) {
			return false
		}
	}
	var summary ragel.SyntaxSummary
	var reg ragel.TokenRegisters
	if obs.Summary.Read(&summary) == nil || obs.Registers.Read(&reg) == nil {
		return false
	}
	a := (*argumentState)(&reg)
	if a.at(0) != argSelect || !a.gap(1) || a[argFacts]&argControl != 0 ||
		summary.Status.Incomplete() || summary.Tabs != 0 || a[argEnd] != summary.Bytes || st.HasDecoded && int(summary.Processed) != st.NormLen {
		return false
	}
	state := byte(a[argFacts] >> computationShift)
	if state != computeEnd && state != computeTerminated {
		return false
	}
	q := &summary.SQL
	if q.Status != ragel.SyntaxComplete || q.Statements != 1 || q.LinkedClauses != 1 || q.Bindings.Sources != 1 ||
		q.Depth != 1 || q.Calls == 0 || q.Flow.SourcedComputations != q.Calls || q.Calls != q.Groups ||
		q.Comments != 0 || q.Operators != 0 || q.Recoveries != 0 || q.Bindings.ContextCalls != 0 || q.Bindings.SystemVariables != 0 {
		return false
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		words := acts.ChainWords(tr)
		for _, id := range [...]ragel.ChainID{e.ids.sqlSelectFrom, e.ids.sqlTimeBlind} {
			if acts.Chain(tr, id).Hits != 0 {
				return false
			}
			words[id/64] &^= 1 << (id % 64)
		}
		if words != [ragel.DirtyChainWords]uint64{} {
			return false
		}
	}
	return true
}

// Keep the normal grouping semantics (exact spelling and parent) for
// the model. A contextual pass also needs an unambiguous carrier key.
// Inspect only short, already framed names, including those outside K.
// A complex key could alias a plain one after application decoding.
func (w *HTTPRegionWorkspace) uniqueReportKey(index int) bool {
	b := &w.frame.batch
	if len(b.slots) > httpShortGroupLimit {
		return false
	}
	f := &b.slots[index]
	for j := range b.slots {
		peer := &b.slots[j]
		if peer.loc != f.loc || w.views.fields[j].identifier {
			continue
		}
		key := peer.name
		if len(key) == 0 || len(key) > 64 {
			return false
		}
		for k := 0; k < len(key); k++ {
			c := key[k]
			if !isASCIIAlphaByte(c) && c-'0' > 9 && c != '_' {
				return false
			}
		}
		if j != index && strings.EqualFold(key, f.name) {
			return false
		}
	}
	return true
}

// Score the original local evidence without treating its deterministic
// confirmation coordinate as independent support. Never alter a stored
// vector, the legacy request model or an unrelated field.
func (f *HTTPFilter) checkComputation(s *httpValueSlot, r *HTTPFilterResult) bool {
	if s.sqlEvidence || s.canary || s.bare || s.obfuscated || s.template || s.eventAttr || s.placement != noPlacement || s.vector[DimValueMixed] != 0 {
		return false
	}
	v := s.vector
	v[Dim2xMultiPrimConfirm] = 0
	keep, _, n := f.decision.testField(v[:], &f.decision, s, nil)
	r.ScoredValues++
	r.ValueTrees += n
	return !keep
}
