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
	if f == nil || f.Role == 0 || f.RawStart < 0 || f.RawEnd-f.RawStart != f.Raw.Bytes || f.Raw.Bytes == 0 {
		return Projection{Missing: NeedAction}
	}
	p := Projection{RawStart: f.RawStart, RawEnd: f.RawEnd, Role: f.Role, View: ragel.RawView, Missing: missing, Status: a.Status()}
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
