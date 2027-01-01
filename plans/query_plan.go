package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Query preserves literal plus signs. FormData translates only wire '+'.
// Both apply the first raw '=' and raw '&' before any view transformations.
func Query() ragel.FormComponents {
	return ragel.FormComponents{Plan: vecplan.View(ragel.PercentView), Key: QueryName, Value: QueryValue}
}
func FormData() ragel.FormComponents {
	return ragel.FormComponents{Plan: vecplan.View(ragel.FormView), Key: FormName, Value: FormValue}
}

func programs() []ragel.FieldProgram {
	query, form := Query(), FormData()
	return []ragel.FieldProgram{
		{Role: Path, Plan: vecplan.View(ragel.PercentView)},
		{Role: HeaderValue, Plan: headerValuePlan},
		{Role: query.Key, Plan: query.Plan}, {Role: query.Value, Plan: query.Plan},
		{Role: form.Key, Plan: form.Plan}, {Role: form.Value, Plan: form.Plan},
		{Role: CookieName, Plan: vecplan.AnyText()}, {Role: CookieValue, Plan: vecplan.View(ragel.PercentView)},
		{Role: Body, Plan: vecplan.BodySurface()},
		{Role: Opaque, Plan: vecplan.BodySurface()},
		{Role: PartData, Plan: vecplan.AnyText()},
		{Role: PartHeader, Plan: vecplan.AnyText()},
		{Role: JSONName, Plan: vecplan.View(ragel.JSONView), IsolateSyntax: true},
		{Role: JSONString, Plan: vecplan.View(ragel.JSONView), IsolateSyntax: true},
		{Role: JSONLiteral, Plan: vecplan.AnyText(), Validate: jsonLiteral()},
	}
}

func detectorPrograms() []ragel.FieldProgram {
	raw := vecplan.DetectorView(ragel.RawView)
	pct := vecplan.DetectorView(ragel.PercentView)
	frm := vecplan.DetectorView(ragel.FormView)
	jsn := vecplan.DetectorView(ragel.JSONView)
	return []ragel.FieldProgram{
		{Role: Path, Plan: pct},
		{Role: HeaderValue, Plan: detectorHeaderValuePlan},
		{Role: QueryName, Plan: pct}, {Role: QueryValue, Plan: pct},
		{Role: FormName, Plan: frm}, {Role: FormValue, Plan: frm},
		{Role: CookieName, Plan: raw}, {Role: CookieValue, Plan: pct},
		{Role: Body, Plan: vecplan.BodySurface()},
		{Role: Opaque, Plan: vecplan.BodySurface()},
		{Role: PartData, Plan: raw},
		{Role: PartHeader, Plan: raw},
		{Role: JSONName, Plan: jsn, IsolateSyntax: true},
		{Role: JSONString, Plan: jsn, IsolateSyntax: true},
		{Role: JSONLiteral, Plan: raw, Validate: jsonLiteral()},
	}
}

// CookieText uses a distinct identity for each member, with no form-style
// plus conversion. Names do not inherit a neighboring value's decoder.
func CookieText() ragel.ListComponents {
	return ragel.ListComponents{TrimTail: true,
		Key:   ragel.FieldProgram{Role: CookieName, Plan: vecplan.AnyText()},
		Value: ragel.FieldProgram{Role: CookieValue, Plan: vecplan.View(ragel.PercentView)},
	}
}

// Ranked field consumers need language evidence on both roles, but the
// terminal tuple only on candidate values. Compile each specialization
// once. The public full-vector bindings above remain independent.
func rankedText(p *ragel.GrammarPlan, value ragel.Role) *ragel.GrammarPlan {
	q, err := p.WithTerminalSelection(value, vecplan.RankedTextForms)
	if err != nil {
		panic(err)
	}
	return q
}

var (
	rankedQuery       = rankedText(Query().Plan, QueryValue)
	rankedForm        = rankedText(FormData().Plan, FormValue)
	rankedCookieKey   = rankedText(CookieText().Key.Plan, CookieValue)
	rankedCookieValue = rankedText(CookieText().Value.Plan, CookieValue)
)

// RankedQuery preserves raw pluses for the ranking path.
func RankedQuery() ragel.FormComponents {
	c := Query()
	c.Plan = rankedQuery
	return c
}

// RankedFormData uses form decoding for the ranking path.
func RankedFormData() ragel.FormComponents {
	c := FormData()
	c.Plan = rankedForm
	return c
}

// RankedCookieText keeps attribute names independent from value spelling.
func RankedCookieText() ragel.ListComponents {
	c := CookieText()
	c.Key.Plan, c.Value.Plan = rankedCookieKey, rankedCookieValue
	return c
}
