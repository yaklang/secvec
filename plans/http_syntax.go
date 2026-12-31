package plans

import "github.com/yaklang/minirehs/ragel"

// HTTPFieldSyntax declares the extra structure products on the same flow
// program. A field profile is attached to the physical occurrence. In
// particular, literal '+' is preserved everywhere except an encoded form.
func HTTPFieldSyntax(p *ragel.FlowPlan, base ragel.SyntaxOptions, cookiePercent bool) (*ragel.FlowPlan, error) {
	bindings := make([]ragel.SyntaxBinding, 0, 18)
	for _, part := range []ragel.FlowPart{
		FlowQueryName, FlowQueryValue, FlowFormName, FlowFormValue, FlowTarget, FlowHeaderValue,
		FlowCookieName, FlowCookieValue, FlowSetCookieName, FlowSetCookieValue, FlowBody, FlowOpaque,
		FlowJSONName, FlowJSONString, FlowJSONLiteral, FlowPartHeader, FlowPartData,
	} {
		opt := base
		switch part {
		case FlowTarget, FlowQueryValue:
			opt.Field = ragel.FieldPercent
		case FlowFormValue:
			opt.Field = ragel.FieldForm
		case FlowCookieValue:
			// Keep the physical profile alongside the optional interpretation.
			// The same decoder serves both the configured percent track and
			// the alternative. The output selector can retain just the raw
			// spelling when no structured argument was established.
			opt.Field = ragel.FieldPercent
			if !cookiePercent {
				opt.FieldAlternatives |= 1 << ragel.FieldPercent
			}
		case FlowSetCookieValue:
			if cookiePercent {
				opt.Field = ragel.FieldPercent
			}
		case FlowJSONString:
			opt.Field = ragel.FieldJSONString
		}
		bindings = append(bindings, ragel.SyntaxBinding{Part: part, Options: opt})
	}
	return p.WithSyntax(bindings...)
}
