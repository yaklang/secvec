package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

var layoutSubscription = sync.OnceValues(func() (*ragel.RegionReduction[*ragel.ColumnFormReader], error) {
	p := vecplan.PayloadLayout()
	return ragel.CompileRegionReduction(0, p.Reader)
})

// The committed summary owns only classes and source coordinates. The
// compact and extended positional budgets have different valid domains.
type payloadLayoutFacts struct {
	ragel.ColumnFormsResult
	open, close, dots int
	indexed           bool
}

func takeLayout(summary ragel.ColumnFormsResult, a ragel.FlowActions, indexed bool) payloadLayoutFacts {
	st := a.Statistics()
	if st.BytesTotal != summary.Width || a.Status() != 0 {
		summary = ragel.ColumnFormsResult{Status: ragel.Invalid}
	}
	return payloadLayoutFacts{summary, int(st.Freq['(']), int(st.Freq[')']), int(st.Freq['.']), indexed}
}
func (f payloadLayoutFacts) has(mask uint64) bool { return f.Status == 0 && f.Forms&mask != 0 }
func (f payloadLayoutFacts) literalRoles() (file, ranges, record, pairs, identifier, comparison bool) {
	return f.has(vecplan.LayoutFile), f.has(vecplan.LayoutRange) && f.open == f.close, f.has(vecplan.LayoutRecord),
		f.has(vecplan.LayoutPairs), f.has(vecplan.LayoutIdentifier),
		f.has(vecplan.LayoutSelectorComparison) || f.has(vecplan.LayoutTypedComparison) && !f.has(vecplan.LayoutBareComparison)
}
func (f payloadLayoutFacts) expressionRoles() (typed, column, selector, member, projection bool) {
	return f.has(vecplan.LayoutTypedCall), f.has(vecplan.LayoutColumnCall),
		f.dots <= 16 && f.has(vecplan.LayoutSlice|vecplan.LayoutMeasure), f.has(vecplan.LayoutMemberTest), f.has(vecplan.LayoutScalarProjection)
}
func (f payloadLayoutFacts) bindingSpans() (end int, interrupted bool, begin int, bound bool) {
	interrupted = f.has(vecplan.LayoutInterrupted)
	if v := f.Spans[vecplan.LayoutAssignmentValue]; f.has(vecplan.LayoutAssignment) && v.Valid && f.Equal&1 != 0 {
		end = v.End
	}
	if v := f.Spans[vecplan.LayoutProduct]; f.has(vecplan.LayoutTemplate) && v.Valid && v.End == f.Width {
		begin, bound = v.Start, true
	}
	return
}
func (f payloadLayoutFacts) dataRoles() (computed, closed bool) {
	return f.indexed && f.Status == 0 && f.Nested&1 != 0, f.indexed && f.Status == 0 && f.Nested&2 != 0
}
func (f payloadLayoutFacts) resultFlowRoles() (read, digest bool) {
	return f.indexed && f.has(vecplan.LayoutRead), f.indexed && f.has(vecplan.LayoutDigest)
}
func (f payloadLayoutFacts) requestFilterSpan() (lo, hi int, execution bool) {
	v := f.Spans[vecplan.LayoutCallbackName]
	if !f.indexed || !f.has(vecplan.LayoutCallback) || !v.Valid {
		return
	}
	return v.Start, v.End, f.has(vecplan.LayoutExecution)
}
func (f payloadLayoutFacts) linkMember(pos int) (lo, hi int, escaped, link bool, callEnd int) {
	if f.Status != 0 || pos < 0 || pos > f.Width {
		return
	}
	for _, i := range [...]int{vecplan.LayoutQuotedKey, vecplan.LayoutDirectKey} {
		v := f.Spans[i]
		if !v.Valid || !v.Name.Present || v.Through != pos {
			continue
		}
		lo, hi, escaped = v.Start, v.End, i == vecplan.LayoutQuotedKey
		link = vecplan.ProjectKeyRoles(hi-lo, v.Name.Forms)&vecplan.KeyLink != 0
		break
	}
	for _, i := range [...]int{vecplan.LayoutDirectCall, vecplan.LayoutUnquotedCall} {
		v := f.Spans[i]
		if v.Valid && v.Start == pos {
			callEnd = v.End
			break
		}
	}
	return
}

// scalarLayoutContext contains only committed evidence, with the same
// scope regardless of whether the declaration runs on a field or a whole
// document. Compact deliberately excludes exhausted punctuation indexes.
type scalarLayoutContext struct {
	roles   scalarRoles
	layout  payloadLayoutFacts
	compact bool
	stats   ragel.StreamStats
	sum     segmentSummary
	vector  PVec2x
	pre     payloadCues
}

func (s *scalarLayoutContext) whole() bool {
	if s == nil {
		return false
	}
	f := &s.layout
	return f.Status == 0 && f.Width > 0 && f.Width == s.stats.BytesTotal && s.sum.span.Start == 0 &&
		s.sum.span.End == f.Width && !s.sum.inCodeFence && s.stats.NullBytes == 0
}

func (s *scalarLayoutContext) explainsLiteral(label string) bool {
	if !s.whole() || !s.roles.raw || s.stats.HasDecoded || s.stats.B64Len != 0 || s.sum.hardExploit || !s.sum.zeroChainHits ||
		s.sum.dominantChainID >= 0 || s.sum.packerSignal != 0 || s.pre.peak != 0 || s.pre.active != 0 || s.vector[DimReconScannerSignal] != 0 {
		return false
	}
	f := &s.layout
	_, closed := f.dataRoles()
	if closed && label == ClassCMDi {
		return true
	}
	if !s.compact {
		return false
	}
	file, ranges, record, pairs, id, comparison := f.literalRoles()
	typed, column, selector, member, _ := f.expressionRoles()
	switch label {
	case ClassCMDi:
		return file || ranges || record || comparison || typed || column || selector || member || f.has(vecplan.LayoutQuantity|vecplan.LayoutContact|vecplan.LayoutFileLabel|vecplan.LayoutTransform)
	case ClassCodeWebShell, ClassOpenRedirect:
		return f.has(vecplan.LayoutFileLabel | vecplan.LayoutTransform)
	case ClassSuspiciousObfusc:
		return s.stats.BytesTotal >= 24 && s.stats.Alphas >= 12 && s.roles.form &&
			(pairs || (f.has(vecplan.LayoutKeyPair) && !f.has(vecplan.LayoutReservedKey) && f.Equal&6 == 2))
	case ClassReconScanner:
		return id || f.has(vecplan.LayoutTimestamp|vecplan.LayoutQuantity)
	case ClassCRLF:
		return member
	}
	return false
}

// scalarRoles snapshots the independent evidence needed by the bounded
// grammars. Nothing in the result can re-enter the stream, even after
// the delivery lease has expired.
type scalarRoles struct {
	raw, form, system, comment, expression bool
	escaped, conflict, decoded             bool
	heading                                vecplan.HeadingEdges
}

func (p *payloadActions) scalarRoles(a ragel.FlowActions) (r scalarRoles) {
	prog, _ := declaredPayload()
	acts := a.Results()
	if p == nil || !a.FromProgram(prog) || !acts.Available(ragel.TrackRaw) {
		return r
	}
	f := &p.flags
	r.raw = true
	r.form = acts.AnyFlag(f.morphFormKV)
	r.system = acts.Chain(ragel.TrackRaw, p.ids.sqlErrorSys).Unfenced > 0
	r.comment = acts.Flag(ragel.TrackRaw, f.doubleDash)
	r.expression = acts.Chain(ragel.TrackRaw, p.ids.sstiExprGadget).Unfenced > 0
	r.escaped = acts.Flag(ragel.TrackRaw, f.escapedWord)
	r.decoded = acts.Available(ragel.TrackDecoded)
	r.conflict = acts.ActiveChains(ragel.TrackRaw) != 0 || acts.ActiveChains(ragel.TrackDecoded) != 0
	for _, flag := range [...]ragel.FlagID{f.commandAction, f.promptImperativeTok, f.hardSQLCore, f.hardSQLConfirm, f.hardCmdUnix, f.hardCmdWin, f.hardUnixShellTok, f.hardXSS} {
		if acts.AnyFlag(flag) {
			r.conflict = true
			break
		}
	}
	if r.decoded {
		st := a.Statistics()
		if st.NormSymbols != 0 {
			r.heading, _ = vecplan.CaptureHeading(projector.CompleteLiterals(a, ragel.TrackDecoded, st.NormLen))
		}
	}
	return r
}

// bindingEvidence projects a fully scoped role and its source witness.
// Only a complete, split return predicate stands on its own. Other roles
// need an independent model nomination and the matching raw action.
func (s *scalarLayoutContext) bindingEvidence(prior PayloadDetection) (PayloadDetection, bool) {
	if !s.whole() || !s.roles.raw || prior.Alert || prior.Incomplete || prior.Prediction.AllowlistVetoed ||
		s.stats.HasFences || s.stats.HighBytes != 0 || s.stats.Ctrls != 0 || s.stats.B64Len != 0 {
		return prior, false
	}
	f := &s.layout
	role, family := "", prior.Prediction.Label
	lo, hi := 0, f.Width
	if f.Width >= 24 && f.Width <= ragel.MaxLayoutBytes && !s.stats.HasDecoded && f.has(vecplan.LayoutReturnedCondition) && f.Equal&8 != 0 {
		role, family = "returned_predicate", ClassNoSQLiLDAPi
	} else if prior.Prediction.IsAttack {
		end, condition, begin, bound := f.bindingSpans()
		switch family {
		case ClassSQLi:
			if s.compact && s.roles.system && end > 0 {
				role, hi = "sql_binary_assignment", end
			} else if s.compact && !s.roles.system && s.roles.comment && condition {
				role = "sql_interrupted_condition"
			}
		case ClassSSTI:
			if _, _, execution := f.requestFilterSpan(); execution && prior.Review && !s.stats.HasDecoded && s.roles.expression {
				role = "template_request_callback"
			} else if s.compact && s.roles.expression && bound {
				role, lo = "template_arithmetic", begin
			}
		}
	}
	if role == "" || lo < 0 || lo >= hi || hi > f.Width {
		return prior, false
	}
	prior.Family, prior.Source, prior.Risk = family, PayloadFromBehavior, 1
	prior.Alert, prior.Review = true, false
	prior.Evidence = PayloadMatch{ByteStart: lo, ByteEnd: hi, DominantChain: role, Localized: true}
	return prior, true
}

// plainWord accounts for all contraction and character classes on a
// single committed spelling. A decoded word and a quoted Unicode token
// have separate provenance. The latter has no URL-decoded lane.
func (s *scalarLayoutContext) plainWord(family string) bool {
	if !s.whole() || family == ClassPromptInjection || !s.roles.raw || s.roles.conflict || s.sum.hardExploit {
		return false
	}
	st := &s.stats
	if st.BytesTotal > summaryDecodeBytes || !st.ValidUTF8 || st.HasFences || st.Ctrls != 0 || st.B64Len > 0 ||
		st.BidiMarkHits != 0 || st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 || st.HTMLEntCount != 0 || st.HexUniEsc != 0 || st.CommentHits != 0 {
		return false
	}
	if !st.HasDecoded {
		units := int(st.Freq['\\'])
		return family == ClassOpenRedirect && s.roles.escaped && units >= 2 && units*6 == st.BytesTotal
	}
	if !s.roles.decoded || !st.NormValidUTF8 || st.NormHighBytes != st.NormLetterBytes || st.NestedLayers < 1 || st.NestedLayers > 2 {
		return false
	}
	triples, plus := int(st.Freq['%']), int(st.Freq['+'])
	if triples == 0 || triples*3 != st.URLEncBytes || plus != 0 && !st.QueryPlusDecoded || st.NormLen+triples*2*st.NestedLayers != st.BytesTotal {
		return false
	}
	// Every escaped character must be a letter byte, a separator or
	// part of the heading introducer. No mixed-depth or residual syntax.
	plain := st.NormAlphas + st.NormDigits
	if st.Alphas+st.Digits+triples+plus != st.BytesTotal || plain+triples+plus != st.NormLen ||
		st.NormHighBytes+st.NormBlanks+st.NormSymbols != triples+plus {
		return false
	}
	n := st.NormSymbols
	if n == 0 {
		return st.NormLetterBytes != 0
	}
	h := s.roles.heading
	return n >= 1 && n <= 6 && st.NormLen-n >= 3 && st.NormAlphas+st.NormLetterBytes >= 2 &&
		h.Levels == 1<<(n-1) && !h.ExtraSeparator && !h.TrailingSeparator
}

// A lexical checksum hit can end before a newline or inside a larger
// document. Establish the single-statement boundary from the committed
// morphology, counters and raw flags before using it as context.
func (p *payloadActions) singleChecksum(a ragel.FlowActions, summary *ragel.MorphemeSummary, segment segmentSummary) bool {
	prog, _ := declaredPayload()
	if p == nil || !a.FromProgram(prog) || summary == nil || summary.Status != ragel.MorphemeStatusComplete ||
		summary.BoundMask&ragel.MorphBoundCommentCand != 0 || !summary.HasRawRule(p.reactive.outputChecksum) {
		return false
	}
	st, raw := a.Statistics(), a.Results()
	if !raw.Available(ragel.TrackRaw) || segment.inCodeFence || segment.span.Start != 0 || segment.span.End != st.BytesTotal ||
		segment.sourceCodeSignal > .2 || segment.minJSSignal > .2 || st.HasFences || st.HasDecoded || !st.ValidUTF8 ||
		st.Ctrls != 0 || st.NullBytes != 0 || st.Backslashes != 0 || st.B64Len != 0 ||
		st.Freq['\n']+st.Freq['\r'] != 0 || st.QuotesSingle+st.QuotesDouble != 2 || st.RawTrim.LastByte != ';' {
		return false
	}
	for _, c := range [...]byte{'(', ')', ';'} {
		if st.Freq[c] != 1 {
			return false
		}
	}
	f, v := &p.flags, &p.slots
	for _, flag := range [...]ragel.FlagID{f.leadingComment, f.leadingCode, f.leadingMarkup, f.htmlDocMarkup, f.xmlCloseTag, f.standaloneSQL, f.tmplDelims} {
		if raw.Flag(ragel.TrackRaw, flag) {
			return false
		}
	}
	for _, slot := range [...]ragel.SlotID{v.srcDecls, v.srcKeywords, v.jsModuleHdr, v.mdMarkers, v.htmlBlocks} {
		if raw.Slot(ragel.TrackRaw, slot) > 0 {
			return false
		}
	}
	return true
}
