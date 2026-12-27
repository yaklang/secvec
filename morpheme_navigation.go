package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// Admit a possible path, key and encoded value. Punctuation shared
// between different tracks is never evidence for the binding.
func bindingShape(st *ragel.StreamStats) bool {
	if st.URLEncBytes == 0 || st.HasFences || st.NullBytes != 0 {
		return false
	}
	check := func(t ragel.TrackTrimStats, mask uint64) bool {
		const pair = 1<<'/' | 1<<'.' | 1<<'?' | 1<<'='
		return (t.FirstByte == '/' || t.FirstByte|0x20 == 'h' && mask&(1<<':') != 0) && mask&pair == pair && mask&(1<<' '|1<<'\r'|1<<'\n'|1<<'#'|1<<'&') == 0
	}
	return check(st.RawTrim, st.RawByteMask[0]) || st.HasDecoded && check(st.NormTrim, st.NormByteMask[0])
}

// Split an optional absolute origin on retained syntax terms. Rebuild
// only the bounded, verified name needed to compare the two origins.
func routePath(w *morpheme.Workspace, a []morpheme.Atom, target []byte) []morpheme.Atom {
	if len(a) < 2 || a[0].Op == morpheme.OpDiv {
		return a
	}
	if len(a) < 9 || !(w.IdentifierIsFold(a[0], "http") || w.IdentifierIsFold(a[0], "https")) ||
		a[1].Kind != morpheme.AtomColon || a[2].Op != morpheme.OpDiv || a[3].Op != morpheme.OpDiv {
		return nil
	}
	var name [255]byte
	n := 0
	for i := 4; i < len(a); i++ {
		if a[i].Op == morpheme.OpDiv {
			if i < 7 || (i-4)%2 == 0 || sameNavigationDomain(name[:n], target) {
				return nil
			}
			return a[i:]
		}
		if i%2 != 0 {
			if a[i].Op != morpheme.OpDot || n >= len(name) {
				return nil
			}
			name[n] = '.'
			n++
			continue
		}
		buf, k := w.IdentifierSpelling(a[i])
		if k == 0 || n+int(k) > len(name) || a[i].Flags&morpheme.AtomFlagAlphaNumeric == 0 {
			return nil
		}
		n += copy(name[n:], buf[:k])
	}
	return nil
}

// A complete route must own one named assignment. Only pass the
// strictly shorter, independently reduced operand to the existing
// authority grammar. An ordinary URL, a pathname or an incidental link
// supplies neither the destination role nor an unconditional block.
func routeReference(w *morpheme.Workspace, origin []byte) islandDecision {
	x, ok := w.CompleteEscapedBinding()
	if !ok {
		return islandDecision{}
	}
	r, valid := readNavigation(x.Value.Bytes, navigationDestination)
	if !valid || !r.relative || len(origin) > 0 && sameNavigationDomain(origin, r.host) {
		return islandDecision{}
	}
	path := routePath(w, x.Head, r.host)
	if len(path) < 2 || len(path)%2 != 0 {
		return islandDecision{}
	}
	for i, a := range path {
		if i%2 == 0 {
			if a.Op != morpheme.OpDiv || a.ViewEnd-a.ViewStart != 1 {
				return islandDecision{}
			}
		} else if !a.IsIdentifierLike() || a.Roles&morpheme.RoleVarSigil != 0 {
			return islandDecision{}
		}
	}
	last := path[len(path)-1]
	route, n := w.IdentifierSpelling(last)
	key, k := w.IdentifierSpelling(x.Key)
	dispatch := routingKey(route[:n]) || w.IdentifierIsFold(last, "go") || w.IdentifierIsFold(last, "out") ||
		w.IdentifierIsFold(last, "jump") || w.IdentifierIsFold(last, "open")
	login := w.IdentifierIsFold(last, "login") || w.IdentifierIsFold(last, "signin") || w.IdentifierIsFold(last, "logout")
	resource := w.IdentifierIsFold(x.Key, "url") || w.IdentifierIsFold(x.Key, "to") ||
		w.IdentifierIsFold(x.Key, "uri") || w.IdentifierIsFold(x.Key, "u")
	if !(dispatch || login) || !(routingKey(key[:k]) || dispatch && resource) {
		return islandDecision{}
	}
	return islandDecision{family: ClassOpenRedirect, start: x.Value.RawStart, end: x.Value.RawEnd, recover: true, decoded: true, contextual: true}
}

// A typed non-default service binding can corroborate a request-level
// review. A URI alone, including a numeric host or a nonstandard port,
// carries no fetch intent. Require a complete operand and an independent
// field classification. This observation cannot authorize blocking.
func (trace *familyTrace) serviceReference(w *morpheme.Workspace) islandDecision {
	p, ok := w.CompleteReference()
	if !ok || !p.Octets || p.Port == 0 || !p.PathTerm || p.Interpolated {
		return islandDecision{}
	}
	if !(p.SchemeIs("dict") && p.Port != 2628 || p.SchemeIs("gopher") && p.Port != 70) {
		return islandDecision{}
	}
	label, score := trace.predictIsland(w)
	if label != ClassSSRF || score <= .5 {
		return islandDecision{}
	}
	return islandDecision{family: label, strength: score, start: p.RawStart, end: p.RawEnd,
		decoded: p.View != morpheme.ViewRaw, contextual: true}
}
