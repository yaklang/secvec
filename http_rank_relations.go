//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Field relations use one committed track at a time. A missing witness
// is a demand, not the negative answer to a pending question.
type relationQuestion uint16

const (
	questionElement relationQuestion = 1 << iota
	questionComment
	questionPacked
	questionComparison
	questionSQL
)

type relationAnswers struct{ done, positive relationQuestion }

func (a relationAnswers) known(q relationQuestion) bool { return a.done&q != 0 }
func (a relationAnswers) yes(q relationQuestion) bool   { return a.positive&q != 0 }

// Only identifiers and committed numerical facts can reach decide.
type behaviorTrack struct {
	flags                         *payloadFlagIDs
	regs                          *payloadRegIDs
	ids                           *payloadChainIDs
	stats                         *ragel.StreamStats
	coords                        ragel.DecodedCoordinates
	lane                          trackRelations
	mask                          *[4]uint64
	loc                           ParamLocation
	extracted, requestPath, angle bool
}

func (in *behaviorTrack) decide(meta *httpFieldMeta, v *PVec2x, answers relationAnswers) (HTTPBehavior, relationQuestion) {
	r, mask, loc, extractedLeaf := in.lane, in.mask, in.loc, in.extracted
	n, tr := r.width, r.tr
	container := meta.container

	flag := func(id ragel.FlagID) bool { return r.a.Flag(tr, id) }
	hit := func(id ragel.ChainID) bool { return r.a.Chain(tr, id).Unfenced > 0 }
	has := func(b int) bool { return mask[b>>6]&(1<<(b&63)) != 0 }
	f, id := in.flags, in.ids
	scalar := loc != LocBody || container == httpJSON || container == httpForm || container == httpMultipart ||
		extractedLeaf || (container == httpRPC && mask[0]&0xffffffff == 0)
	if scalar && flag(f.maskedSystemPath) {
		return HTTPBehaviorSystemPath, 0
	}
	if has('.') && flag(f.callbackEndpoint) && (loc != LocBody || n <= 2048) {
		return HTTPBehaviorCallback, 0
	}
	if scalar && tr == ragel.TrackRaw && n > 0 && in.angle && !meta.truncated && !meta.broken && !meta.overflow &&
		!meta.filename && !meta.conflict && v[DimPrimXSSTagDOM] >= .8 && behaviorScalar(v) {
		if !answers.known(questionElement) {
			return 0, questionElement
		}
		if answers.yes(questionElement) {
			return HTTPBehaviorActiveMarkup, 0
		}
	}
	if loc == LocPath && in.requestPath && tr == ragel.TrackRaw && has('*') && n <= maxNumericView &&
		!meta.truncated && !meta.overflow && !meta.broken {
		if !answers.known(questionComment) {
			return 0, questionComment
		}
		if answers.yes(questionComment) {
			return HTTPBehaviorSQL, 0
		}
	}
	if loc == LocPath && has('+') && flag(f.pathProjection) {
		return HTTPBehaviorSQL, 0
	}
	// A completed statement is not a partial lexical signal. Its
	// prefix and suffix have already been bounded on the same track.
	if scalar && (flag(f.sqlFragment) || flag(f.encodedPredicate) && (flag(f.numericPredicate) || flag(f.numericOrdinals))) && (n > 2048 || loc == LocHeader || container == httpMultipart) &&
		loc != LocPath && meta.component == httpValueOnly && !meta.filename && !meta.fileContent &&
		!meta.truncated && !meta.conflict && !meta.broken && !meta.overflow && meta.invalidEscapes == 0 &&
		r.a.FenceTransitions(tr) == 0 && behaviorScalar(v) && !flag(f.leadingComment) {
		return HTTPBehaviorSQL, 0
	}
	// Weak lexical signals are common in embedded documents. Restrict
	// syntax combinations to bounded scalar regions.
	if n > 2048 || !scalar {
		return 0, 0
	}
	// These relations need a whole argument. Never infer its start and end
	// from different fields or from different decoding tracks.
	if (loc == LocQuery || loc == LocCookie || container == httpForm || container == httpJSON || extractedLeaf) &&
		meta.component == httpValueOnly && !meta.truncated && !meta.broken && !meta.overflow && !meta.filename &&
		r.a.FenceTransitions(tr) == 0 {
		if (flag(f.boundComparison) || !meta.conflict && (flag(f.numericPredicate) || flag(f.numericOrdinals) || flag(f.scalarSubquery) || flag(f.sqlFragment)) ||
			flag(f.pathProjection) && has('+')) && behaviorScalar(v) && !flag(f.leadingComment) {
			return HTTPBehaviorSQL, 0
		}
		if flag(f.boundListing) {
			return HTTPBehaviorCommand, 0
		}
		if has('<') && has('[') && n >= 9 && r.a.Chain(tr, id.xssScriptOpen).Unfenced == 1 {
			if !answers.known(questionPacked) {
				return 0, questionPacked
			}
			if answers.yes(questionPacked) {
				return HTTPBehaviorActiveMarkup, 0
			}
		}
		if has('<') &&
			n <= 256 && has('>') && hit(id.xssDirectCall) && r.attributeCall(in.regs, id, in.stats.BytesTotal, in.coords) {
			return HTTPBehaviorActiveMarkup, 0
		}
		if flag(f.highRiskFile) && r.boundPath(id) {
			return HTTPBehaviorSystemPath, 0
		}
	}
	if loc == LocPath && (flag(f.pathDelay) || flag(f.pathPredicate)) && !has('/') &&
		r.a.FenceTransitions(tr) == 0 && behaviorScalar(v) {
		if flag(f.pathDelay) {
			return HTTPBehaviorCommand, 0
		}
		if !flag(f.standaloneSQL) && !flag(f.leadingComment) && !hit(id.sqlSelectFrom) && !has('\n') && !has('\r') {
			return HTTPBehaviorSQL, 0
		}
	}
	if has('=') && has(':') && (has('(') || has('.')) && behaviorScalar(v) {
		if _, end := r.attribute(in.regs, in.stats.BytesTotal); end != 0 {
			return HTTPBehaviorActiveMarkup, 0
		}
	}
	quote := has('\'') || has('"')
	if flag(f.computedOutput) && v[Dim2xSuppressSourceCode] == 0 &&
		v[Dim2xSuppressMinifiedJS] == 0 && v[Dim2xSuppressArticleHTML] == 0 {
		return HTTPBehaviorCommand, 0
	}
	if (has('|') || has('&') || has(';')) && hit(id.cmdShellExec) {
		// Resolve repeated pipelines with both quote styles on this track.
		// A lone separator or a command-shaped metadata key is insufficient.
		repeated := r.a.Chain(tr, id.cmdShellExec).Unfenced >= 2
		// A plus inferred as whitespace in a path needs the stronger
		// segment proof above. Preserve explicitly encoded command gaps.
		explicit := tr == ragel.TrackDecoded && loc == LocPath && !in.stats.QueryPlusDecoded
		if has('`') && hit(id.cmdSubshell) ||
			repeated && flag(f.pipeCommand) && has('|') && has('\'') && has('"') ||
			extractedLeaf && repeated && hit(id.cmdUnixDirect) && (flag(f.highRiskFile) || has('"') || has('\'')) ||
			flag(f.shellDelay) && (repeated || explicit) ||
			loc == LocHeader && has('{') && has('}') && has('(') && has(')') && hit(id.cmdUnixDirect) {
			return HTTPBehaviorCommand, 0
		}
	}
	// Punctuation-only evidence needs a textual scalar. In compressed
	// binary data these unrelated symbols often co-occur by chance.
	if n <= 512 && !has(0) && (container != httpMultipart || mask[0]&0xffffffff == 0) && has('`') && has('\'') && has('"') && has('$') && (has('%') || has('\\')) && has('{') && !has('}') && flag(f.unclosedDoubleBrace) {
		return HTTPBehaviorTemplateProbe, 0
	}
	if has('<') && has('>') && quote && flag(f.xxeActive) && flag(f.urlAuthCue) && (has('!') || has(':')) {
		return HTTPBehaviorExternalEntity, 0
	}
	// An interrupted scalar followed by a complete predicate and a
	// comment is independently useful even if the numeric constants
	// do not occur in the legacy tautology dictionary.
	if quote && flag(f.quotedComparison) && !flag(f.standaloneSQL) && !flag(f.leadingComment) &&
		!hit(id.sqlSelectFrom) && !has('\n') && !has('\r') && r.a.FenceTransitions(tr) == 0 &&
		v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0 {
		return HTTPBehaviorSQL, 0
	}
	// Document and source-code suppressors run during the same payload
	// pass. Do not restore a lexical SQL match they have discounted.
	if max(v[DimPrimSQLDML], v[DimPrimSQLFunc], v[DimPrimTautology]) < minHTTPValueRisk {
		return 0, 0
	}

	union := hit(id.sqlUnionCore) && (hit(id.sqlUnionFrom) || flag(f.hardSQLUnionNull) || flag(f.doubleDash) || quote && has(','))
	combined := (flag(f.hardSQLCore) || flag(f.hardSQLUnionNull)) &&
		(hit(id.sqlErrorSys) || hit(id.sqlTimeBlind) || hit(id.sqlSelectFrom)) && (has(',') || has('=') || flag(f.doubleDash))

	if union {
		if !answers.known(questionSQL) {
			return 0, questionSQL
		}
		if answers.yes(questionSQL) {
			return HTTPBehaviorSQL, 0
		}
	}
	// Only the two neighbors of a short comparison may still be required.
	if quote && has('=') {
		if hit(id.sqlQuoteTaut) || hit(id.sqlBareTaut) {
			if !answers.known(questionComparison) {
				return 0, questionComparison
			}
			if answers.yes(questionComparison) {
				return HTTPBehaviorSQL, 0
			}
		}
		if has(' ') && !has('\n') && !has('\r') && !has(';') && !has('<') && !has('>') && r.a.FenceTransitions(tr) == 0 &&
			!flag(f.leadingComment) && flag(f.sqlCommentDash) && flag(f.sqlBoolOrSelectSpace) {
			return HTTPBehaviorSQL, 0
		}
	}
	if combined {
		if !answers.known(questionSQL) {
			return 0, questionSQL
		}
		if answers.yes(questionSQL) {
			return HTTPBehaviorSQL, 0
		}
	}
	return 0, 0
}
