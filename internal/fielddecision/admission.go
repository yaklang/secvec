//go:build minirehs_regions

package fielddecision

// FieldStage records the first unmet requirement. A request for more
// evidence never constitutes a positive or a negative security verdict.
type FieldStage uint8

const (
	FieldUnbound FieldStage = iota
	FieldProject
	FieldInspect
	FieldSettled
)

// FieldLane is the input to the post-scan decision. No scan or lookup
// interface crosses this boundary. Deferred and partial views retain
// their own completion requirements.
type FieldLane struct {
	Effects                                            Effects
	Width                                              int
	Fault, UnsupportedRole, InvalidText, BlockedPrefix bool
	NeedsPercentProof                                  bool
}

type FieldLayout uint8

const (
	FieldAlpha FieldLayout = iota
	FieldNatural
	FieldStructured
)

type FieldStep struct {
	Layout                    FieldLayout
	Stage                     FieldStage
	RawShape, DecodedShape    bool
	MorphChecked, SingleLayer bool
}

func (f FieldLane) Next() FieldStep {
	if f.Fault || f.UnsupportedRole || f.InvalidText || f.BlockedPrefix {
		return FieldStep{Stage: FieldProject}
	}
	if f.NeedsPercentProof || !f.Effects.Known || f.Width < 1 {
		return FieldStep{}
	}
	x, y, ok := f.Effects.Sparse(false)
	if !ok {
		return FieldStep{Stage: FieldProject, MorphChecked: true}
	}
	return FieldStep{Stage: FieldInspect, RawShape: x, DecodedShape: y, MorphChecked: true}
}
