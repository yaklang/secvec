package projector

import "github.com/yaklang/minirehs/ragel"

// Requirement names missing products. An unobserved product never has
// the semantics of an observed negative result.
type Requirement uint16

const (
	NeedAction Requirement = 1 << iota
	NeedSegment
	NeedFocus
	NeedPrimary
	NeedNormalized
	NeedDocument
	NeedNarrowing
	NeedBudget
)

// PayloadResult owns the completed payload coordinates. The primary,
// normalized and secondary action streams describe the same wire field.
// Independent text diagnostics remain on FieldFacts, even if a separate
// syntax subscription could not finish its reduction.
func PayloadResult(f *ragel.FieldFacts, a ragel.FlowActions, values [128]float32, missing Requirement) Projection {
	return ColumnResult(f, ragel.FlowIdentity{}, ragel.RawView, a.Status(), values, missing)
}

// ColumnResult commits the coordinates of a single declared spelling.
// A fragmented production has a physical envelope wider than its logical
// source. Only a committed gap permits the two lengths to differ.
func ColumnResult(f *ragel.FieldFacts, id ragel.FlowIdentity, view ragel.GrammarView, status ragel.GrammarStatus, values [128]float32, missing Requirement) Projection {
	if f == nil || f.Role == 0 || f.RawStart < 0 || f.RawEnd <= f.RawStart || f.Raw.Bytes <= 0 {
		return Projection{Missing: NeedAction}
	}
	width := f.RawEnd - f.RawStart
	if width < f.Raw.Bytes || (width > f.Raw.Bytes) != id.Discontinuous ||
		view != ragel.RawView && (view != f.Derived.View || f.Derived.Transform != 0 || f.Derived.Bytes == 0) {
		return Projection{Missing: NeedAction}
	}
	p := Projection{RawStart: f.RawStart, RawEnd: f.RawEnd, Role: f.Role, View: view, Missing: missing, Status: status}
	if p.Status != 0 {
		p.Missing |= NeedBudget
		return p
	}
	p.Vector = values
	if p.Missing == 0 {
		p.finalize()
	}
	return p
}

// CompleteLiterals selects a complete track for the current field only.
// Use it only inside the action callback. It rejects unavailable tracks
// and widths that do not match the complete spelling.
func CompleteLiterals(a ragel.FlowActions, track ragel.TrackKind, width int) ragel.LiteralProjection {
	if width <= 0 || a.Status() != 0 {
		return ragel.LiteralProjection{}
	}
	st := a.Statistics()
	size := 0
	switch track {
	case ragel.TrackRaw:
		size = st.BytesTotal
	case ragel.TrackDecoded:
		size = st.NormLen
	case ragel.TrackBase64:
		size = st.B64Len
	}
	if width != size {
		return ragel.LiteralProjection{}
	}
	return a.Literals(track)
}
