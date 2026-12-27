//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// cookieOutputStep binds only the immutable lane result and the field
// role. Publication and the request counters are handled separately.
func cookieOutputStep(out ragel.RegionOutput, fx fielddecision.Effects, m *httpFieldMeta, limit int) (next fielddecision.CookieStep, fit float32) {
	if out.Role() != cookieValueRole || m.cookieHead&cookieHeadKnown == 0 || m.wireForm&formChecked == 0 ||
		m.component != httpValueOnly || m.identifier || m.cookieFragment {
		return
	}
	n := out.Width()
	t, ok := out.Transforms()
	if !ok {
		return
	}
	v, ok := out.Profile(ragel.TrackRaw)
	if !ok {
		return
	}
	// Keep high-byte and incomplete cases pending until all requested
	// transforms have committed. No inference from a zeroed track.
	if t.Decoded || v.High != 0 || t.URLBytes != 0 {
		return
	}
	env, known := out.Envelope(ragel.TrackRaw)
	if !known {
		return
	}
	markers := m.cookieHead
	requiresRole := m.argument != 0 && m.argument != ragel.SyntaxJSON &&
		!(m.argument == ragel.SyntaxJavaScript && n >= 6) &&
		!(m.argument == ragel.SyntaxSQL && n >= 6 && markers&cookieNumberLead != 0)
	next = (fielddecision.CookieLane{
		Width: n, Effects: fx,
		Fault: m.broken || m.conflict || m.truncated || n > limit || m.overflow || m.noTrack || m.dotQuote ||
			m.invalidEscapes != 0 || m.terminalCommand || m.literal || t.PercentSigns != 0,
		UnsupportedRole: requiresRole,
		InvalidText: t.Null != 0 || t.Control != 0 || !v.UTF8 || t.Fences || t.Comments != 0 || t.UnicodeEscapes != 0 ||
			t.Entities != 0 || t.UnicodeEvents != 0 || (v.Mask[0]&0xffffffff) != 0 || (v.Mask[1]>>63) != 0,
		BlockedPrefix: env.LastByte == '#' || n >= 4 && m.wireForm&formTransferPrefix != 0 && !(n >= 12 && markers&cookieEnvelope != 0),
	}).Next()
	if next.Stage != fielddecision.CookieInspect || m.nameBinding == 0 || m.nameBinding.affectsValue() ||
		m.filename || m.fileContent || t.Backslashes != 0 || n < 5 || n > 4096 {
		return
	}
	x := &v.Mask
	// The word-only branch additionally requires a binary prefix/footer
	// proof. Preserve that demand whenever the envelope permits either.
	word := !next.RawShape && x[0]&nonFieldWord[0]|x[1]&nonFieldWord[1] == 0
	needWord := word && n >= 6 && (env.FirstByte&15 == 8 || n >= 28 && env.LastByte == 'B' || maskHas(x, '.'))
	active := fielddecision.CookieSpelling{
		Width: n, Forms: m.wireForm, Complete: true, WordPending: needWord,
		Key:           m.wireForm&formContainsKey != 0 || maskHas(x, '[') || maskHas(x, ']'),
		Encoded:       markers&cookieEscapeHead != 0 || n >= 8 && n <= 384 && x[0]&nonEncodedScalarMask0 == 0 && x[1]&nonEncodedScalarMask1 == 0 && !m.noEncodedProof && !markers.transferExcluded(n, x),
		Document:      x[0]&maskRegexRuleCand[0]|x[1]&maskRegexRuleCand[1] != 0 || n >= 24 && x[0]&maskCfgLogCand[0]|x[1]&maskCfgLogCand[1] != 0,
		ValidAlphabet: x[0]&nonCleanCookieTildeB64Mask0|x[1]&(nonCleanCookieTildeB64Mask1&^(1<<('|'&63))) == 0,
		PipeForm:      isPureCleanCookiePipeMask(x), Pipe: maskHas(x, '|'), Padding: maskHas(x, '='), Separator: maskHas(x, '~'),
	}
	if !active.Settle(next, fx) {
		return
	}
	next.Stage = fielddecision.CookieSettled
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
	r.begin(out)
	if w.sparseActive && i >= w.rankUntil && m.copies == 0 && m.repeatSlot == 0 &&
		(!reuseNeutralValues || w.neutral == nil || w.neutral.read == w.neutral.write || w.neutral.pending[w.neutral.read].index != i) && !w.refocus && w.structure == nil && w.semantic == nil &&
		w.execution == nil && w.budget.business == nil && w.context.builder == nil && w.context.route == nil &&
		i >= w.sampling.active && w.trace == nil && w.wireTrace == nil && w.probe == nil {
		var fit float32
		r.step, fit = cookieOutputStep(out, r.effects, m, w.decodeLimit())
		if r.step.Stage == fielddecision.CookieSettled {
			r.ready = false
			w.batchStart = i + 1
			w.resetPostC99Cache(i)
			w.skipZeroSignalValueStats(i, out.Width(), LocCookie, w.frame.batch.slots[i].name, uint8(DimAlphaIdentPurity+1), fit, nil)
			return ragel.RegionResolved
		}
	}
	r.projectRecords(out)
	return ragel.RegionPending
}
