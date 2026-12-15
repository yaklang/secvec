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
func behaviorBasis(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind, kind HTTPBehavior, loc ParamLocation, data []byte) HTTPBehaviorBasis {
	if sc.Stats.HasFences || sc.TrackTotalFenceToggles(tr) != 0 ||
		tr == ragel.TrackDecoded && (sc.Stats.QueryPlusDecoded || loc == LocCookie) {
		return HTTPBasisUnknown
	}
	f := &e.flags
	flag := func(id ragel.FlagID) bool { return sc.TrackHasFlag(tr, id) }
	if flag(f.leadingComment) || flag(f.leadingCode) {
		return HTTPBasisUnknown
	}
	switch kind {
	case HTTPBehaviorSQL:
		// A linked query or UNION within a full statement is insufficient.
		// Require a bounded predicate or a terminal projection on the
		// same track. A keyword at the start can make it a whole query.
		if flag(f.standaloneSQL) || flag(f.leadingMarkup) {
			return HTTPBasisUnknown
		}
		if flag(f.boundComparison) || flag(f.quotedComparison) || flag(f.pathProjection) {
			return HTTPBasisPredicate
		}
		if linkedDelay(sc, e, tr, data) {
			return HTTPBasisLinkedCall
		}
	case HTTPBehaviorCommand:
		hits := sc.TrackUnfencedHits(tr, e.ids.cmdShellExec)
		if hits >= 2 && (flag(f.pipeCommand) || flag(f.shellDelay)) ||
			hits != 0 && sc.TrackUnfencedHits(tr, e.ids.cmdSubshell) != 0 {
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

// A function name can be part of application code. Require an interrupted
// scalar, a preceding connector and a completed single numeric operand.
// The direct call must end at the very same offset as the linked chain.
// Only the bytes adjacent to the recorded intervals are inspected.
func linkedDelay(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind, data []byte) bool {
	lead, ok := unfencedSpan(sc, tr, e.ids.sqlTimeBlind)
	if !ok {
		return false
	}
	call, ok := unfencedSpan(sc, tr, e.ids.sqlTimeDirect)
	if !ok || lead.to != call.to || lead.from >= call.from {
		return false
	}
	t := sc.Stats.RawTrim
	if tr == ragel.TrackDecoded {
		t = sc.Stats.NormTrim
	}
	return scalarCall(t, lead, call, data)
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

// argumentBehavior has already verified the entire token sequence, its
// byte extent and the field's decode map. Reject interpretations requiring
// cookie percent-decoding without an application contract. Standalone
// statements and directory listings remain detection-only.
// Consume the exact accepted reducer. An identity mapping can have no
// changes and still have run a field-specific plan rather than a raw one.
func argumentBasis(a *argumentState, field *ragel.FieldSyntax, kind HTTPBehavior, loc ParamLocation) HTTPBehaviorBasis {
	if a == nil || field != nil && loc == LocCookie {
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
