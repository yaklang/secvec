//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans/cookie"
)

// cookieContext is an independent value, not the mutable batch metadata.
// Only role, spelling and integrity evidence can reach the output decision.
type cookieContext struct {
	nameBinding                              bindingRole
	argument                                 ragel.SyntaxLanguage
	wireForm                                 uint16
	cookieHead                               cookieLeadFacts
	name                                     cookieplan.NameFacts
	identifier, pair                         bool
	value, fault, attachment, noEncodedProof bool
}

func (m *httpFieldMeta) cookieContext() cookieContext {
	return cookieContext{
		nameBinding: m.nameBinding, argument: m.argument, wireForm: m.wireForm, cookieHead: m.cookieHead,
		name: m.cookieName, identifier: m.identifier, pair: m.component == httpPair,
		value: m.component == httpValueOnly && !m.identifier && !m.cookieFragment,
		fault: m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.dotQuote ||
			m.invalidEscapes != 0 || m.terminalCommand || m.literal,
		attachment: m.filename || m.fileContent, noEncodedProof: m.noEncodedProof,
	}
}

// cookieWordLeaf is shared with the full lane. Below 200 bytes the
// filename grammar requires an eligible terminal class. At 200..512
// it has a separate repetition rule. Long fields outside that grammar
// retain the other consumers. Punctuation, controls and non-ASCII
// spellings have independent path grammars.
func (m cookieContext) wordLeaf(n int, x [4]uint64, last byte) bool {
	return m.value && !m.fault && !m.attachment && n >= 5 && (n < 200 || n > 512) &&
		m.cookieHead&(cookieplan.HeadKnown|cookieplan.FileClass) == cookieplan.HeadKnown && m.wireForm&formChecked != 0 &&
		last != '.' && (x[0]&nonFieldWord[0]|x[1]&nonFieldWord[1]|x[2]|x[3]) == 0
}

// A dot alone does not request a filename reader. The transport
// grammar has already classified the terminal suffix and the complete
// field has no separators, escaped bytes or path components. In the
// long-leaf range, a folded frequency below 64 is also a strict upper
// bound on the longest run. Unknown histograms cannot prove this.
func (m cookieContext) excludesFilename(st *ragel.StreamStats) bool {
	n, x := st.BytesTotal, &st.RawByteMask
	if n > 512 {
		return true
	}
	if n < 200 {
		return m.wordLeaf(n, *x, st.RawTrim.LastByte)
	}
	if !m.value || m.fault || m.attachment || m.cookieHead&(cookieplan.HeadKnown|cookieplan.FileClass) != cookieplan.HeadKnown ||
		m.wireForm&formChecked == 0 || st.RawTrim.LastByte == '.' || st.HasAnyRawByte(&nonFieldWord) {
		return false
	}
	seen := 0
	for c := 'a'; c <= 'z'; c++ {
		count := int(st.Freq[c]) + int(st.Freq[c-32])
		if count >= 64 {
			return false
		}
		seen += count
	}
	for c := '0'; c <= '9'; c++ {
		if st.Freq[c] >= 64 {
			return false
		}
		seen += int(st.Freq[c])
	}
	return seen+int(st.Freq['_'])+int(st.Freq['-'])+int(st.Freq['.']) == n
}

// cookieOutputStep binds only the immutable lane result and the field
// role. Publication and the request counters are handled separately.
func cookieOutputStep(out ragel.RegionOutput, fx fielddecision.Effects, m cookieContext, limit int) (next fielddecision.FieldStep, fit float32) {
	t, hasT := out.Facts().Transforms()
	return cookieOutputStepWithTransforms(out, fx, m, limit, t, hasT)
}

func cookieOutputStepWithTransforms(out ragel.RegionOutput, fx fielddecision.Effects, m cookieContext, limit int, t ragel.TransformProfile, hasT bool) (next fielddecision.FieldStep, fit float32) {
	switch out.Meta().Role {
	case cookieValueRole:
		if !m.value || m.cookieHead&cookieplan.HeadKnown == 0 || m.wireForm&formChecked == 0 {
			return
		}
	case cookieNameRole:
		if !m.identifier || m.name&cookieplan.NameBound == 0 {
			return
		}
	case cookiePairRole:
		if !m.pair || m.name&cookieplan.NameBound == 0 {
			return
		}
	default:
		return
	}
	n := out.Width()
	if !hasT {
		return
	}
	facts := out.Facts()
	v, ok := facts.Profile(ragel.TrackRaw)
	if !ok {
		return
	}
	// A decoded view can satisfy the transport obligation while still
	// requiring a distinct lexical projection and decision.
	if v.High != 0 || !t.Decoded && t.URLBytes != 0 {
		return
	}
	var layer bool
	var d ragel.ViewProfile
	if t.Decoded {
		var committed bool
		d, committed = facts.Profile(ragel.TrackDecoded)
		if !committed || d.High != 0 {
			return
		}
		layer = (fielddecision.CookieTransform{
			RawWidth: n, ViewWidth: d.Width, Depth: t.Depth, PercentSigns: t.PercentSigns, URLBytes: t.URLBytes,
			Active: t.Decoded, SingleURL: t.SingleURL, Plus: t.Plus, RawPlus: maskHas(&v.Mask, '+'), Residual: maskHas(&d.Mask, '%'), Backslash: t.Backslashes != 0,
		}).Layer()
		if !layer && t.URLBytes > 0 && (maskHas(&d.Mask, '%') || t.UnicodeEscapes != 0 || n-d.Width != 2*(t.URLBytes/3)) &&
			!simpleEscapeSpelling(out.Literals(ragel.TrackRaw)) {
			return fielddecision.FieldStep{Stage: fielddecision.FieldProject}, 0
		}

	}
	env, known := facts.Envelope(ragel.TrackRaw)
	if !known {
		return
	}
	markers := m.cookieHead
	transfer, envelope, numeric := m.wireForm&cookieplan.FormTransferPrefix != 0, markers&cookieplan.Envelope != 0, markers&cookieplan.NumberLead != 0
	if !m.value {
		// No prefix term crosses the name delimiter. A pair uses
		// the spelling of its name but the width of the full pair.
		transfer, envelope = m.name&cookieplan.NameTransfer != 0, m.name&cookieplan.NameEnvelope != 0
		numeric = env.LeadWS == 0 && env.FirstByte >= '0' && env.FirstByte <= '9'
	}
	requiresRole := m.argument != 0 && (m.identifier || m.argument != ragel.SyntaxJSON &&
		!(m.argument == ragel.SyntaxJavaScript && n >= 6) &&
		!(m.argument == ragel.SyntaxSQL && n >= 6 && numeric))
	next = (fielddecision.FieldLane{
		Width: n, Effects: fx,
		Fault:           m.fault || n > limit || t.PercentSigns > t.URLBytes/3,
		UnsupportedRole: requiresRole,
		InvalidText: t.Null != 0 || t.Control != 0 || !v.UTF8 || t.Fences || t.Comments != 0 || t.UnicodeEscapes != 0 ||
			t.Entities != 0 || t.UnicodeEvents != 0 || (v.Mask[0]&0xffffffff) != 0 || (v.Mask[1]>>63) != 0,
		BlockedPrefix: env.LastByte == '#' || n >= 4 && transfer && !(n >= 12 && envelope),
	}).Next()
	next.SingleLayer = layer
	if m.identifier {
		if next.Stage == fielddecision.FieldInspect && m.name&cookieplan.NameKey == 0 && t.Backslashes == 0 &&
			(!t.Decoded || layer && t.SingleURL && d.UTF8 && plainCookieIdentifier(&d.Mask) && cookieTrackKeyFree(out, ragel.TrackDecoded, &d)) {
			next.Stage = fielddecision.FieldSettled
			fit = 1
		}
		return
	}
	if next.Stage != fielddecision.FieldInspect || m.nameBinding == 0 || m.nameBinding.affectsValue() ||
		m.attachment || t.Backslashes != 0 || n < 5 || n > 4096 {
		return
	}
	if m.pair {
		if m.name&cookieplan.NameKey == 0 && m.argument == 0 {
			fit = cookiePairOutput(out, &next, fx, &t, &v, &d, &env)
		}
		return
	}
	if t.Decoded || !m.value {
		return
	}
	x := &v.Mask
	// The word-only branch additionally requires a binary prefix/footer
	// proof. Preserve that demand whenever the envelope permits either.
	word := !next.RawShape && x[0]&nonFieldWord[0]|x[1]&nonFieldWord[1] == 0
	needWord := word && n >= 6 && (env.FirstByte&15 == 8 || n >= 28 && env.LastByte == 'B' || maskHas(x, '.') &&
		(fx.Raw&fielddecision.ClassicalMarkup != 0 || mayHaveRuntimeFactory(v.Mask, n)))
	// Only the exact wire spelling has both the terminal and the head.
	leaf := m.wordLeaf(n, *x, env.LastByte) && m.wireForm&cookieplan.FormTransferPrefix == 0 &&
		(n < 263 || m.wireForm&cookieplan.FormExcludedPosition == 0)
	if leaf && maskHas(x, '-') && maskLetter(x, 'f') && maskLetter(x, 'i') {
		bits, known := out.Literals(ragel.TrackRaw).Bits()
		leaf = known && bits&(1<<(factExcerptBase+upExcerptName)) == 0
	}
	active := fielddecision.CookieSpelling{
		Width: n, Forms: cookieFormFacts(m.wireForm), Complete: true, WordPending: needWord, Leaf: leaf,
		Key:           m.wireForm&cookieplan.FormContainsKey != 0 || maskHas(x, '[') || maskHas(x, ']'),
		Encoded:       markers&cookieplan.EscapeHead != 0 || n >= 8 && n <= 384 && x[0]&nonEncodedScalarMask0 == 0 && x[1]&nonEncodedScalarMask1 == 0 && !m.noEncodedProof && !markers.transferExcluded(n, x),
		Document:      x[0]&maskRegexRuleCand[0]|x[1]&maskRegexRuleCand[1] != 0 || n >= 24 && x[0]&maskCfgLogCand[0]|x[1]&maskCfgLogCand[1] != 0,
		ValidAlphabet: x[0]&nonCleanCookieTildeB64Mask0|x[1]&(nonCleanCookieTildeB64Mask1&^(1<<('|'&63))) == 0,
		PipeForm:      isPureCleanCookiePipeMask(x), Pipe: maskHas(x, '|'), Padding: maskHas(x, '='), Separator: maskHas(x, '~'),
	}
	if !active.Settle(next, fx) {
		return
	}
	next.Stage = fielddecision.FieldSettled
	fit = .22
	if v.Digits == 0 && v.Symbols == 0 {
		fit = 1
	}
	return
}

// Only the dispatcher has request accounting capability. The field
// decision obtains neither a workspace nor a raw byte source.
func (w *HTTPRegionWorkspace) resolveCookie(out ragel.RegionOutput) ragel.RegionDemand {
	i := out.Index()
	m := &w.views.fields[i]
	r := &w.cookieOutput
	// Only pending fields publish record projections. Refresh the field
	// identity even when this decision discharges all subscribers.
	r.step = fielddecision.FieldStep{}
	r.effects = fieldEffects(out.Effects(r.plan))
	meta := out.Meta()
	facts := out.Facts()
	r.index, r.role, r.ready = i, meta.Role, true
	if span, known := facts.Range(ragel.TrackRaw, 0, meta.Width); known {
		r.wire = HTTPFieldSpan{Start: span.RawStart, End: span.RawEnd}
	} else {
		r.wire = HTTPFieldSpan{}
	}
	t, hasT := facts.Transforms()
	var decoded int
	if !hasT || t.Decoded {
		decoded = meta.DecodedLen
	}
	if decoded >= 16 {
		flags, _ := cookieDecodedFacts(out.Literals(ragel.TrackDecoded), decoded)
		if flags != 0 {
			m.normCookieForm = flags
		}
	}
	if meta.Health.ContainerStatus&ragel.Overflow == 0 && w.sparseActive && i >= w.rankUntil && m.copies == 0 &&
		(!reuseNeutralValues || w.neutral == nil || w.neutral.read == w.neutral.write || w.neutral.pending[w.neutral.read].index != i) && !w.refocus && w.structure == nil && w.semantic == nil &&
		w.execution == nil && w.budget.business == nil && w.context.builder == nil && w.context.route == nil &&
		i >= w.sampling.active && w.trace == nil && w.wireTrace == nil && w.probe == nil {
		var fit float32
		r.step, fit = cookieOutputStepWithTransforms(out, r.effects, m.cookieContext(), w.decodeLimit(), t, hasT)
		if r.step.SingleLayer && r.step.Stage == fielddecision.FieldSettled {
			if relation, ok := facts.Relation(); ok {
				m.capture(relation)
			}
		}
		if r.step.Stage == fielddecision.FieldSettled {
			r.ready = false
			w.batchStart = i + 1
			w.resetPostC99Cache(i)
			if m.identifier {
				w.skipZeroSignalIdentifier(i, out.Width())
			} else {
				w.commitZeroSignalValue(i, out.Width(), cookieVectorShape(r.step.Layout), fit, &out, nil, nil)
			}
			return ragel.RegionResolved
		}
	}
	if decoded == 0 {
		r.records[1] = recordProjection{}
	}
	r.projectRecords(out)
	return ragel.RegionPending
}
