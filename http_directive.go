//go:build minirehs_regions

package secvec

func (w *HTTPRegionWorkspace) bindDirective(out *HTTPFilterResult) {
	d := w.context.directive
	out.Alert, out.Evidence = true, d
	out.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: d.Index, Location: d.Location}
	if w.values.shadowing {
		w.values.basis = HTTPBasisScopedDirective
	}
}
