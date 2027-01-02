package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// Transfer updates only the standalone payload coordinates of a caller-owned
// nested vector. The transaction, HTTP, transport and wide sketch blocks are
// independent. A false return leaves the destination completely unchanged.
func (p *Projection) Transfer(dst []float32) bool {
	if p == nil || !p.Complete() || len(dst) != 64 && len(dst) != 128 && len(dst) != 256 {
		return false
	}
	copy(dst[:60], p.Vector[:60])
	if len(dst) >= 128 {
		copy(dst[64:88], p.Vector[64:88])
	}
	return true
}

// Field carries the measured prefix before model-specific weighting.
// Status records syntax recovery even
// when every numerical coordinate could be established independently.
type Field struct {
	Relation   ragel.ViewRelation
	Prefix     [Dim2xHasHTTPCtx]float32
	Window     ragel.SyntaxWindow
	Start, End int
	Layers     int
	Normalized int
	Role       ragel.Role
	Status     ragel.GrammarStatus
	Kind       Kind
}

// ModelPrefix applies the same clean-prose adjustment as the existing
// model. Keep the underlying encoding measurements intact for explanation,
// comparisons across roles and projection into other models.
func (f *Field) ModelPrefix() [Dim2xHasHTTPCtx]float32 {
	v := f.Prefix
	if f.Kind == TextField && f.Layers != 0 && v[DimPrimSQLFunc] == 0 && v[DimNaturalTextLike] >= .72 {
		v[DimURLEncodeDensity] *= .25
		v[DimNestedEncodeDepth] = 0
	}
	return v
}

type Kind uint8

const (
	ScalarField Kind = iota + 1
	CallField
	TextField
	FractionField
	// ParameterField has already consumed the complete action facts.
	ParameterField
)

// Compose resolves a field's wire and semantic projections. For a form
// separator the view owns the whole prefix. In an escaped spelling the
// wire still owns length, transitions and entropy. The normalized text
// owns the folded sketch. No part of the result borrows the input.
func Compose(f *ragel.FieldFacts, dst *Field) bool {
	if dst == nil {
		return false
	}
	*dst = Field{}
	if f == nil || f.RawEnd-f.RawStart != f.Raw.Bytes || !f.Raw.Surface.WindowKnown ||
		f.Raw.Transform != 0 || f.Derived.Transform != 0 || !f.Raw.HasTerminal || !f.Raw.Terminal.Rollup.Partitioned {
		return false
	}
	raw := &f.Raw
	transformed := raw.Terminal.Forms
	var p Projection
	view := ragel.RawView
	if transformed&fieldplan.TextPlusPhrase != 0 && f.Derived.View == ragel.FormView {
		view = ragel.FormView
	}
	if !Into(f, view, &p) {
		return false
	}
	v := raw
	if view != ragel.RawView {
		v = &f.Derived
	}
	forms := v.Terminal.Forms
	kind := ScalarField
	norm, layers := 0, 0
	switch {
	case f.Status != 0:
		// The delimiters failed to close at EOF. The admitted prefix has no
		// escapes, numbers, operators or undecided word. Keep the recovery.
		if f.Status != ragel.Invalid|ragel.Recovered || v.Status != f.Status ||
			v.Bytes > 23 || forms&fieldplan.TextGroupPrefix == 0 || v.Terminal.FollowedHits != 0 ||
			v.Surface.Imbalance == 0 || v.Words != 0 || v.Classes != 0 || v.Surface.Unclosed {
			return false
		}
		kind = CallField
	case transformed&fieldplan.TextEscapedPhrase != 0 && (f.Derived.View == ragel.FormView || f.Derived.View == ragel.PercentView):
		var d Projection
		if !Into(f, f.Derived.View, &d) || !d.Complete() || f.Derived.Terminal.Forms&fieldplan.TextPhrase == 0 {
			return false
		}
		norm = f.Derived.Bytes
		escapes := (raw.Bytes - norm) / 2
		if escapes <= 0 || norm+2*escapes != raw.Bytes {
			return false
		}
		layers = 1
		p.Vector[DimURLEncodeDensity] = Clamp(float64(3*escapes) / float64(raw.Bytes) * 1.5)
		p.Vector[DimNestedEncodeDepth] = .45
		p.Vector[DimNaturalTextLike] = max(p.Vector[DimNaturalTextLike], d.Vector[DimNaturalTextLike])
		p.Vector[DimPrimSQLFunc] = d.Vector[DimPrimSQLFunc]
		p.Vector[Dim2xSubSQLiTimeError] = d.Vector[Dim2xSubSQLiTimeError]
		// The prose and clean-encoding gates are independent. Symbol
		// density belongs to the source, not its normalized spelling.
		nt := p.Vector[DimNaturalTextLike]
		if nt >= .68 && p.Vector[DimSymbolDensity] < .14 || nt >= .72 && p.Vector[DimPrimSQLFunc] == 0 {
			p.Vector[Dim2xSuppressProse] = .94
		}
		copy(p.Vector[SketchDimStart:SketchDimStart+SketchDimCount], d.Vector[SketchDimStart:SketchDimStart+SketchDimCount])
		kind = TextField
	case !p.Complete():
		return false
	case forms&fieldplan.TextPhrase != 0:
		kind = TextField
	case forms&fieldplan.TextCalls != 0:
		kind = CallField
	case forms&fieldplan.TextDigitsPoint != 0:
		kind = FractionField
	}
	if layers > 0 {
		dst.Relation = ragel.ViewRelation{Active: true, Depth: layers, Raw: layout(&f.Raw), Decoded: layout(&f.Derived), PercentSigns: (raw.Bytes - norm) / 2, URLBytes: 3 * ((raw.Bytes - norm) / 2)}
	}
	copy(dst.Prefix[:], p.Vector[:Dim2xHasHTTPCtx])
	dst.Status, dst.Role, dst.Start, dst.End = f.Status, f.Role, f.RawStart, f.RawEnd
	dst.Window, dst.Kind, dst.Layers, dst.Normalized = v.Surface.Window, kind, layers, norm
	return true
}

func layout(v *ragel.ViewFacts) ragel.LayoutCounts {
	count := v.Terminal.Rollup.Counts
	return ragel.LayoutCounts{Width: v.Bytes, Digits: int(byte(count >> (fieldplan.LaneDigits * 8))), Letters: int(byte(count>>(fieldplan.LaneLower*8))) + int(byte(count>>(fieldplan.LaneUpper*8))), Slashes: int(v.Surface.Totals[vecplan.SlashCount]), Spaces: int(v.Surface.Totals[vecplan.SpaceCount])}
}
