//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

type spellingFact struct {
	width    int
	mask     [4]uint64
	complete bool
}
type memberTrackLabels struct {
	index            int
	observed, labels [2]bool
}

func (l *memberTrackLabels) classify(index int, m *httpFieldMeta, f spellingFact, normalized bool) bool {
	if index != l.index || !intactMember(m) || !f.complete || f.width <= 0 {
		return false
	}
	track := 0
	if normalized {
		track = 1
	}
	if !l.observed[track] {
		l.labels[track] = vecplan.LabelAlphabet().Covers(f.mask)
		l.observed[track] = true
	}
	return l.labels[track]
}

func intactMember(m *httpFieldMeta) bool {
	return !m.truncated && !m.broken && !m.conflict && !m.overflow && !m.noTrack && !m.dotQuote && !m.cookieFragment && !m.quotedRecord && !m.filename && !m.fileContent && m.invalidEscapes == 0 && !m.terminalCommand && !m.literal
}

// A negative result is local to the filename consumer. Other syntax,
// field and model subscriptions are independent.
func (f spellingFact) excludesFile(m *httpFieldMeta, last byte, histogram *ragel.StreamStats) bool {
	if !f.complete || !intactMember(m) || m.identifier || m.component != httpValueOnly || f.width < 5 || last == '.' || m.wireForm&formChecked == 0 || m.cookieHead&(cookieplan.HeadKnown|cookieplan.FileClass) != cookieplan.HeadKnown || !vecplan.LabelAlphabet().Covers(f.mask) {
		return false
	}
	if f.width < 200 || f.width > 512 {
		return true
	}
	if histogram == nil || histogram.BytesTotal != f.width {
		return false
	}
	// A histogram is bounded evidence of the longest possible folded run.
	n := 0
	for c := 'a'; c <= 'z'; c++ {
		count := int(histogram.Freq[c]) + int(histogram.Freq[c-32])
		if count >= 64 {
			return false
		}
		n += count
	}
	for c := '0'; c <= '9'; c++ {
		count := int(histogram.Freq[c])
		if count >= 64 {
			return false
		}
		n += count
	}
	return n+int(histogram.Freq['_'])+int(histogram.Freq['-'])+int(histogram.Freq['.']) == f.width
}

func (f cookieLeadFacts) transferCandidate(n int) bool {
	if f&cookieplan.HeadKnown == 0 || n < 8 || n > 384 {
		return false
	}
	return n%2 == 0 && f&cookieplan.HexDigit != 0 || n <= 344 && n%4 != 1 && f&cookieplan.TransferPreview != 0
}

type memberDecision struct {
	labels                        memberTrackLabels
	path, destination, obfuscated bool
}
type memberContent struct {
	raw, canonical                              spellingFact
	analyzed, rawShape, filenameKnown, assigned bool
}
type memberBinding struct {
	content memberContent
	policy  memberDecision
}

func (b *memberBinding) bind(i int, reused bool) {
	if !reused || i != b.policy.labels.index+1 {
		b.content = memberContent{}
	}
	b.policy = memberDecision{labels: memberTrackLabels{index: i}}
}

// layoutReceipt is a declaration of the *next* consumer, not a safety
// disposition. Even a settled layout requires an independent complete
// payload column, ranking, and the message policy.
type layoutReceipt struct {
	start, end int
	raw, view  spellingFact
	changed    bool
	part       uint8
	stage      fielddecision.FieldStage
	shape      uint8
	fit        float32
}

func recordLayout(f *ragel.FieldFacts, complete bool) (d layoutReceipt) {
	d.start, d.end = f.RawStart, f.RawEnd
	d.raw = spellingFact{f.Raw.Bytes, f.Raw.Mask, complete && f.Raw.Status == 0 && d.end-d.start == f.Raw.Bytes}
	d.view = d.raw
	if f.Derived.View != ragel.RawView {
		d.view = spellingFact{f.Derived.Bytes, f.Derived.Mask, complete && f.Derived.Transform == 0 && f.Derived.Status == 0}
		d.changed = f.Raw.Bytes != f.Derived.Bytes || f.Raw.Mask != f.Derived.Mask
	}
	return
}

func (d *layoutReceipt) choose(loc ParamLocation, m *httpFieldMeta, v *PVec2x, ready bool) {
	d.stage = fielddecision.FieldProject
	d.shape, d.fit = 0, 0
	if !ready || !d.raw.complete || !d.view.complete || !intactMember(m) || d.raw.width <= 0 || m.nameBinding&bindingRole(vecplan.BindingType|vecplan.BindingPrototype) != 0 {
		return
	}
	d.shape, d.fit = fieldShape(v)
	d.stage = fielddecision.FieldInspect
	if m.identifier {
		if loc == LocPath {
			return
		}
		if loc == LocCookie && m.cookieName != cookieplan.NameBound {
			return
		}
		if !d.changed && vecplan.LabelAlphabet().Covers(d.raw.mask) {
			d.shape, d.fit = DimAlphaIdentPurity+1, 1
			d.stage = fielddecision.FieldSettled
		}
		return
	}
	if loc == LocCookie && m.component == httpPair {
		if m.cookieName != cookieplan.NameBound || m.nameBinding&bindingRole(vecplan.BindingReady) == 0 {
			return
		}
		if d.changed && vecplan.CaptionAlphabet().Covers(d.view.mask) && maskHas(&d.view.mask, ' ') {
			d.shape, d.fit = DimNaturalTextLike+1, .8
			d.stage = fielddecision.FieldSettled
		} else if !d.changed && vecplan.WordAlphabet().Covers(d.view.mask) {
			d.shape, d.fit = DimAlphaIdentPurity+1, .22
			d.stage = fielddecision.FieldSettled
		}
		return
	}
	if m.component != httpValueOnly || d.raw.width > cookieplan.RoleFormLimit {
		return
	}
	if loc == LocCookie {
		if m.wireForm&formChecked == 0 {
			return
		}
		x := ProjectCookieValue(cookieplan.Spelling{Width: d.raw.width, Mask: d.raw.mask, Forms: uint64(m.wireForm), Measured: true})
		if x.Identifier || x.Token || x.SensorToken || x.NumericMap || m.wireForm&cookieplan.FormDelimited != 0 {
			d.stage = fielddecision.FieldSettled
			return
		}
	}
	if vecplan.LabelAlphabet().Covers(d.view.mask) {
		d.stage = fielddecision.FieldSettled
	}
}

func (d *layoutReceipt) apply(m *httpFieldMeta) {
	if d.stage != fielddecision.FieldSettled {
		return
	}
	m.shape, m.fit = d.shape, d.fit
	if d.changed {
		m.layers = 1
	}
}

// A record layout carries no verdict. A negative spelling, failed
// decoder or a missing independent word subscription cannot prove it.
func (d *layoutReceipt) object(complete, spaced, wordBlocked bool) bool {
	if !d.raw.complete || !d.view.complete || !complete || spaced && wordBlocked || d.view.width < 5 || !vecplan.RecordAlphabet().Covers(d.view.mask) {
		return false
	}
	m := &d.view.mask
	return maskHas(m, '{') && maskHas(m, '}') && maskHas(m, ':') && !maskHas(m, '[') && !maskHas(m, ']')
}
