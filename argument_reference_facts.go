//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

var argumentCommandForms = func() *ragel.TrackClassifier {
	p, err := vecplan.ArgumentCommandForms()
	if err != nil {
		panic(err)
	}
	return p
}()

// ObserveArgumentCommands adds the two permitted spellings to the calling
// program before compilation. Capture consumes a completed field only.
func ObserveArgumentCommands(b *ragel.Builder) error {
	return b.ObserveClassifier(argumentCommandForms)
}

// HTTPCommandFacts stores the two outcomes separately. It has no reader,
// input or callback lifetime and may be projected after another field.
type HTTPCommandFacts struct {
	raw, transfer bool
	width         int
	transformed   bool
	changes       uint32
	known         bool
	pending       bool
}

func CaptureHTTPCommand(a ragel.FlowActions) (f HTTPCommandFacts) {
	s := a.Statistics()
	f.width = s.BytesTotal
	if a.Status() != 0 {
		f.pending = true
		return
	}
	raw, ok := a.Literals(ragel.TrackRaw).Classes(argumentCommandForms)
	if !ok {
		return
	}
	f.known = true
	f.raw = raw != 0
	f.transformed = s.HasDecoded
	if !s.HasDecoded || !s.SingleLayerURL || s.NormLen > s.BytesTotal {
		return
	}
	transfer, ok := a.Literals(ragel.TrackDecoded).Classes(argumentCommandForms)
	f.known = ok
	f.transfer = ok && transfer != 0
	f.changes = uint32((s.BytesTotal - s.NormLen) / 2)
	if s.QueryPlusDecoded {
		f.changes += uint32(s.Freq['+'])
	}
	return
}

// HTTPCommandProjection describes independent syntax evidence, without
// changing a request decision or granting a shadow basis to cookie data.
type HTTPCommandProjection struct {
	Evidence          HTTPBehaviorEvidence
	Basis             HTTPBehaviorBasis
	Changes           uint32
	Pending, Observed bool
}

func (f HTTPCommandFacts) Project(index int, loc ParamLocation, width int, view ragel.TrackKind) (v HTTPCommandProjection) {
	if width != f.width {
		return
	}
	v.Pending = f.pending
	if !f.known {
		return
	}
	var matched bool
	switch view {
	case ragel.TrackRaw:
		matched = f.raw
	case ragel.TrackDecoded:
		matched = f.transfer
		if f.transformed {
			v.Changes = f.changes
		} else if loc != LocCookie {
			matched = f.raw
			view = ragel.TrackRaw
		}
	default:
		return
	}
	v.Observed = true
	if matched {
		v.Evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorCommand, Index: index, Location: loc, Track: view}
		if loc != LocCookie {
			v.Basis = HTTPBasisArgument
		}
	}
	return
}

// Both tracks use the same symbolic classifier. The effective track is
// already a decoded column. Reading its raw action bit never starts a
// second layer, even when the value contains another percent marker.
func registerFieldObservers(b *ragel.Builder) {
	if err := ObserveArgumentCommands(b); err != nil {
		panic(err)
	}
	if err := b.ObserveFollowing(vecplan.TransportEscapes()); err != nil {
		panic(err)
	}
}

func listingSignal(o ragel.FlowOutput, a ragel.FlowActions, part ragel.FlowPart) (bool, uint32) {
	if part != plans.FlowCookieValue && part != plans.FlowQueryValue && part != plans.FlowFormValue {
		return false, 0
	}
	f, _ := o.FactsPtr()
	if f == nil || f.Status != 0 || f.Raw.Status != 0 || f.Derived.Transform != 0 || o.Identity().Boundary != 0 || o.RecoveredSource() {
		return false, 0
	}
	bits, ok := a.Literals(ragel.TrackRaw).Classes(argumentCommandForms)
	if !ok || bits == 0 {
		return false, 0
	}
	if o.ActionView() == ragel.RawView {
		return true, 0
	}
	d := f.Raw.Bytes - f.Derived.Bytes
	if d < 0 || d%2 != 0 {
		return false, 0
	}
	edits := d / 2
	if o.ActionView() == ragel.FormView {
		if x, ok := o.OriginalActions(); ok {
			edits += int(x.Statistics().Freq['+'])
		}
	}
	return true, uint32(edits)
}
