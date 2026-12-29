//go:build minirehs_regions

package projector

import "github.com/yaklang/minirehs/ragel"

// TransportSelection is applied to sealed results. Callers can change
// field roles and admission policy without acquiring a scanner.
type TransportSelection struct {
	IncludeBase, Unescape, StripNUL, Transfer, SkipLead bool
}

type TransportSignals struct {
	LiteralHitsLo                                                         uint64
	PeeledLayers                                                          uint8
	Base64Decoded, PaddedTail, HasPeeledNumRelation, HasPeeledBracedArith bool
}

func (r *TransportSignals) add(bits uint16, layer uint8) {
	if bits != 0 {
		r.LiteralHitsLo |= uint64(bits)
		r.PeeledLayers = max(r.PeeledLayers, layer)
	}
}
func (r *TransportSignals) patterns(h ragel.VariantHits) {
	r.HasPeeledNumRelation = r.HasPeeledNumRelation || h.Search != 0
	r.HasPeeledBracedArith = r.HasPeeledBracedArith || h.First != 0
}
func (r *TransportSignals) radix(x ragel.RadixHits, layer uint8) {
	if !x.Decoded {
		return
	}
	r.Base64Decoded = true
	r.add(x.Primary.Base|x.Primary.Extra, layer+1)
	r.add(x.Nested.Base|x.Nested.Extra, layer+2)
	r.patterns(x.Primary)
	r.patterns(x.Nested)
}

func ProjectTransport(f *ragel.VariantFacts, opt TransportSelection) TransportSignals {
	r := TransportSignals{PaddedTail: f.Padded}
	if opt.IncludeBase {
		r.add(f.Direct.Base, 0)
		r.add(f.Tail.Base, 1)
	}
	r.add(f.Tail.Extra|f.TailDecoded.Base|f.TailDecoded.Extra, 1)
	r.add(f.Folded.Base|f.Folded.Extra, 1)
	if opt.Unescape {
		r.add(f.Unescaped.Base|f.Unescaped.Extra, 1)
	}
	if opt.StripNUL {
		r.add(f.Elided.Base|f.Elided.Extra, 1)
	}
	if opt.Transfer {
		if opt.SkipLead {
			r.radix(f.WithoutLead, 0)
		} else {
			r.radix(f.Transfer, 0)
		}
	}
	for i := range f.Layers {
		h := &f.Layers[i]
		if h.Bytes == 0 {
			break
		}
		layer := uint8(i + 1)
		r.add(h.Direct.Base|h.Folded.Base|h.Folded.Extra, layer)
		if i > 0 {
			r.add(h.Direct.Extra, layer)
			r.patterns(h.Direct)
		}
		if opt.Transfer {
			r.radix(h.Transfer, layer)
		}
	}
	return r
}
