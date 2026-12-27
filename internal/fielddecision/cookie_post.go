//go:build minirehs_regions

package fielddecision

// CookieSpelling contains evidence shared by the sparse shape, scalar
// guard and behavioral consumers. Unknown fields stay active.
type CookieSpelling struct {
	Forms                                               CookieForms
	Width                                               int
	ValidAlphabet, PipeForm, Pipe, Padding, Separator   bool
	Complete, Key, Encoded, Document, WordPending, Leaf bool
}

func (f CookieSpelling) Settle(step FieldStep, e Effects) bool {
	if step.Stage != FieldInspect || !f.Complete || f.Key || f.Encoded || f.Document || f.WordPending ||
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

// CookieTransform describes transport evidence only. In particular a
// replacement of a query plus does not prove a percent-encoded view.
type CookieTransform struct {
	RawWidth, ViewWidth, PercentSigns, URLBytes, Depth    int
	Active, SingleURL, Plus, RawPlus, Residual, Backslash bool
}

// Layer proves the exact, ordinary one-layer case. A false result does
// not exclude a second spelling or settle a more permissive grammar.
func (v CookieTransform) Layer() bool {
	return v.Active && v.ViewWidth > 0 && v.Depth <= 1 &&
		!v.Residual && !v.Backslash && v.URLBytes >= 3 &&
		v.RawWidth-v.ViewWidth == 2*(v.URLBytes/3) &&
		(v.SingleURL || !v.Plus && !v.RawPlus && v.URLBytes == 3*v.PercentSigns)
}
