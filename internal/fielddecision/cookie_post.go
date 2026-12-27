//go:build minirehs_regions

package fielddecision

// CookieStage records the first unmet requirement. A request for more
// evidence never constitutes a positive or a negative security verdict.
type CookieStage uint8

const (
	CookieUnbound CookieStage = iota
	CookieProject
	CookieInspect
	CookieSettled
)

// CookieLane is the input to the post-scan decision. No scan or lookup
// interface crosses this boundary. Deferred and partial views retain
// their own completion requirements.
type CookieLane struct {
	Effects                                            Effects
	Width                                              int
	Fault, UnsupportedRole, InvalidText, BlockedPrefix bool
	NeedsPercentProof                                  bool
}

type CookieStep struct {
	Stage                  CookieStage
	RawShape, DecodedShape bool
	MorphChecked           bool
}

func (f CookieLane) Next() CookieStep {
	if f.Fault || f.UnsupportedRole || f.InvalidText || f.BlockedPrefix {
		return CookieStep{Stage: CookieProject}
	}
	if f.NeedsPercentProof || !f.Effects.Known || f.Width < 1 {
		return CookieStep{}
	}
	x, y, ok := f.Effects.Sparse(false)
	if !ok {
		return CookieStep{Stage: CookieProject, MorphChecked: true}
	}
	return CookieStep{Stage: CookieInspect, RawShape: x, DecodedShape: y, MorphChecked: true}
}

// CookieSpelling contains evidence shared by the sparse shape, scalar
// guard and behavioral consumers. Unknown fields stay active.
type CookieSpelling struct {
	Forms                                               uint16
	Width                                               int
	ValidAlphabet, PipeForm, Pipe, Padding, Separator   bool
	Complete, Key, Encoded, Document, WordPending, Leaf bool
}

func (f CookieSpelling) Settle(step CookieStep, e Effects) bool {
	if step.Stage != CookieInspect || !f.Complete || f.Key || f.Encoded || f.Document || f.WordPending ||
		f.Width < 5 || f.Width > 4096 || e.Classical(false, step.RawShape) != 0 {
		return false
	}
	if f.PipeForm || f.Leaf {
		return true
	}
	return (CookieToken{
		Length: f.Width, Forms: f.Forms, ValidAlphabet: f.ValidAlphabet,
		Pipe: f.Pipe, Padding: f.Padding, Separator: f.Separator, AllowSensor: true,
	}).Accept()
}
