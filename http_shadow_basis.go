//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// HTTPBehaviorBasis is a relation in the original behavior's field and
// interpretation. A detected behavior can lack sufficient context to act.
// In particular, a well formed SQL statement, a command name and a callback
// address can all occur in benign source or documentation.
type HTTPBehaviorBasis uint8

const (
	HTTPBasisUnknown HTTPBehaviorBasis = iota
	HTTPBasisPredicate
	HTTPBasisPipeline
	HTTPBasisPathTarget
	HTTPBasisMarkupCall
	HTTPBasisEntityReference
	HTTPBasisArgument
	HTTPBasisLinkedCall
	HTTPBasisScopedDirective
)

// Consume existing events while the lane is live. Never search another
// track for a boundary missing from this one.
func behaviorBasis(acts ragel.ActionFacts, st *ragel.StreamStats, e *payloadRulesEngine, tr ragel.TrackKind, kind HTTPBehavior, loc ParamLocation) HTTPBehaviorBasis {
	if st.HasFences || acts.FenceTransitions(tr) != 0 ||
		tr == ragel.TrackDecoded && (st.QueryPlusDecoded || loc == LocCookie) {
		return HTTPBasisUnknown
	}
	f := &e.flags
	if acts.Flag(tr, f.leadingComment) || acts.Flag(tr, f.leadingCode) {
		return HTTPBasisUnknown
	}
	switch kind {
	case HTTPBehaviorSQL:
		// A linked query or UNION within a full statement is insufficient.
		// Require a bounded predicate or a terminal projection on the
		// same track. A keyword at the start can make it a whole query.
		if acts.Flag(tr, f.standaloneSQL) || acts.Flag(tr, f.leadingMarkup) {
			return HTTPBasisUnknown
		}
		if acts.Flag(tr, f.boundComparison) || acts.Flag(tr, f.quotedComparison) || acts.Flag(tr, f.pathProjection) {
			return HTTPBasisPredicate
		}
		if acts.Chain(tr, e.ids.sqlTimeBlind).Unfenced > 0 && acts.Chain(tr, e.ids.sqlTimeDirect).Unfenced > 0 &&
			wholeLinkedCall(acts, tr, st, e.ids.sqlTimeBlind, e.ids.sqlTimeDirect) {
			return HTTPBasisLinkedCall
		}
	case HTTPBehaviorCommand:
		hits := acts.Chain(tr, e.ids.cmdShellExec).Unfenced
		if hits >= 2 && (acts.Flag(tr, f.pipeCommand) || acts.Flag(tr, f.shellDelay)) ||
			hits != 0 && acts.Chain(tr, e.ids.cmdSubshell).Unfenced != 0 {
			return HTTPBasisPipeline
		}
	case HTTPBehaviorActiveMarkup:
		return HTTPBasisMarkupCall
	case HTTPBehaviorSystemPath:
		return HTTPBasisPathTarget
	case HTTPBehaviorExternalEntity:
		return HTTPBasisEntityReference
	}
	return HTTPBasisUnknown
}

func scalarCall(t ragel.TrackTrimStats, lead, call payloadSpan, data []byte) bool {
	if t.TrimNewlines != 0 || t.FirstNonWS < 0 || t.FirstNonWS > lead.from ||
		t.LastNonWS >= len(data) || call.from <= lead.from || call.from-lead.from > 16 ||
		call.to <= call.from || call.to != lead.to || call.to >= t.LastNonWS || data[call.to-1] != '(' {
		return false
	}
	join := data[lead.from:call.from]
	switch t.FirstByte {
	case '\'', '"':
		// A field starting with a quoted value and containing a later
		// statement cannot borrow the leading quote.
		if lead.from > t.FirstNonWS+1 {
			return false
		}
		if lead.from == t.FirstNonWS {
			join = join[1:]
		}
	default:
		if !jsonDigit(t.FirstByte) || lead.from == t.FirstNonWS ||
			lead.from-t.FirstNonWS > 20 || !isAllDigits(string(data[t.FirstNonWS:lead.from])) {
			return false
		}
	}
	// A chain can cross a small gap. Do not treat arbitrary intervening
	// text, a projection or part of a longer word as a connector.
	join = trimASCIISpaceBytes(join)
	if !httpEqualFold(join, "and") && !httpEqualFold(join, "or") &&
		string(join) != "||" && string(join) != "&&" {
		return false
	}
	// The interval after '(' is at most one 20-digit integer. Refuse
	// an empty, fractional, named, nested or unfinished operand.
	end := call.to
	for end < len(data) && end-call.to < 20 && jsonDigit(data[end]) {
		end++
	}
	return end > call.to && end < len(data) && data[end] == ')'
}

// The declared argument reducer has already verified the entire token sequence, its
// byte extent and the field's decode map. Reject interpretations requiring
// cookie percent-decoding without an application contract. Standalone
// statements and directory listings remain detection-only.
// Consume the exact accepted reducer. An identity mapping can have no
// changes and still have run a field-specific plan rather than a raw one.
func argumentSupport(a *argumentState, mapped bool, kind HTTPBehavior, loc ParamLocation) HTTPBehaviorBasis {
	if a == nil || mapped && loc == LocCookie {
		return HTTPBasisUnknown
	}
	switch kind {
	case HTTPBehaviorCommand, HTTPBehaviorSQL:
		if kind == HTTPBehaviorCommand {
			// A complete command can itself be documentation or a search
			// term. Require a transition to a second operation.
			if (a.at(0) != '(' || !a.postFunctionCommand()) && !a.commandReadTarget(a.at(0)) {
				return HTTPBasisUnknown
			}
		} else {
			if a.constructedOperandBound() {
				// The outer expression may be an interrupted statement.
				// Keep this new local proof detection-only.
				return HTTPBasisUnknown
			}
			switch a.at(0) {
			case 0, argSelect, argFilter, argList, argBackup, argAs:
				return HTTPBasisUnknown
			}
		}
	case HTTPBehaviorActiveMarkup, HTTPBehaviorServerScript, HTTPBehaviorSystemPath:
	default:
		return HTTPBasisUnknown
	}
	return HTTPBasisArgument
}

// wholeLinkedCall relates two committed spans on the same spelling.
// Trimming and positions must both use that track's coordinates.
func wholeLinkedCall(acts ragel.ActionFacts, tr ragel.TrackKind, st *ragel.StreamStats, outer, inner ragel.ChainID) bool {
	n, t := st.BytesTotal, st.RawTrim
	if tr == ragel.TrackDecoded {
		if !st.HasDecoded {
			return false
		}
		n, t = st.NormLen, st.NormTrim
	}
	a, z := acts.UnfencedSpan(tr, outer)
	c, d := acts.UnfencedSpan(tr, inner)
	return n > 0 && a >= 0 && a < c && z == d && int(z) <= n && int(a) == t.LeadWS && int(z) == n-t.TrailWS
}
